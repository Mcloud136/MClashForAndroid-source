package cn.mcloud.mclash.ui

import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.os.Bundle
import android.os.IBinder
import android.util.Log
import android.view.View
import android.widget.AdapterView
import android.widget.ArrayAdapter
import android.widget.ListView
import android.widget.Spinner
import android.widget.TextView
import androidx.fragment.app.Fragment
import cn.mcloud.mclash.R
import cn.mcloud.mclash.service.IMclashCore
import cn.mcloud.mclash.service.MclashCoreService
import org.json.JSONObject
import kotlin.concurrent.thread

class ProxiesFragment : Fragment(R.layout.fragment_proxies) {
    private var core: IMclashCore? = null
    private var bound = false
    private var groups: List<JSONObject> = emptyList()
    private var members: List<String> = emptyList()
    private var health: Map<String, Int> = emptyMap()
    private var groupIndex = 0

    private val connection = object : ServiceConnection {
        override fun onServiceConnected(name: ComponentName?, service: IBinder?) {
            core = IMclashCore.Stub.asInterface(service)
            load()
        }

        override fun onServiceDisconnected(name: ComponentName?) {
            core = null
        }
    }

    override fun onStart() {
        super.onStart()
        bound = requireContext().bindService(
            Intent(requireContext(), MclashCoreService::class.java),
            connection,
            Context.BIND_AUTO_CREATE,
        )
    }

    override fun onStop() {
        if (bound) {
            requireContext().unbindService(connection)
            bound = false
        }
        core = null
        super.onStop()
    }

    private fun load() {
        val service = core ?: return
        thread {
            val result = runCatching { service.nodes() }.getOrNull().orEmpty()
            val root = runCatching { JSONObject(result) }.getOrNull()
            val ok = root?.optBoolean("ok", false) == true
            val list = mutableListOf<JSONObject>()
            val array = root?.optJSONArray("groups")
            if (ok && array != null) {
                for (i in 0 until array.length()) {
                    array.optJSONObject(i)?.let { list.add(it) }
                }
            }
            val healthMap = mutableMapOf<String, Int>()
            val nodes = root?.optJSONArray("nodes")
            if (ok && nodes != null) {
                for (i in 0 until nodes.length()) {
                    val node = nodes.optJSONObject(i) ?: continue
                    val ms = if (node.isNull("health_ms")) null else node.optInt("health_ms")
                    if (ms != null) {
                        healthMap[node.optString("name")] = ms
                    }
                }
            }
            Log.i("MCLASH_TEST", "proxies_loaded ok=$ok groups=${list.size}")
            activity?.runOnUiThread {
                groups = list
                health = healthMap
                groupIndex = groupIndex.coerceIn(0, (groups.size - 1).coerceAtLeast(0))
                bindGroups()
            }
        }
    }

    private fun groupKind(group: JSONObject): String =
        group.optString("kind", "select").ifEmpty { "select" }

    private fun bindGroups() {
        val view = view ?: return
        val spinner = view.findViewById<Spinner>(R.id.group_spinner)
        val status = view.findViewById<TextView>(R.id.proxies_status)
        val best = view.findViewById<TextView>(R.id.proxies_best)
        if (groups.isEmpty()) {
            status.text = getString(R.string.proxies_empty)
            best.text = getString(R.string.proxies_best_node_none)
            best.visibility = View.GONE
            spinner.adapter = null
            val list = view.findViewById<ListView>(R.id.node_list)
            list.adapter = null
            list.onItemClickListener = null
            members = emptyList()
            return
        }
        val labels = groups.map { group ->
            val name = group.optString("name")
            if (groupKind(group) == "select") name else name + getString(R.string.proxies_auto_suffix)
        }
        spinner.adapter = ArrayAdapter(requireContext(), android.R.layout.simple_spinner_dropdown_item, labels)
        spinner.setSelection(groupIndex, false)
        spinner.onItemSelectedListener = object : AdapterView.OnItemSelectedListener {
            override fun onItemSelected(
                parent: AdapterView<*>?,
                selection: View?,
                position: Int,
                id: Long,
            ) {
                groupIndex = position
                bindNodes()
            }

            override fun onNothingSelected(parent: AdapterView<*>?) = Unit
        }
        bindNodes()
    }

    private fun bindNodes() {
        val view = view ?: return
        val list = view.findViewById<ListView>(R.id.node_list)
        val status = view.findViewById<TextView>(R.id.proxies_status)
        val group = groups.getOrNull(groupIndex) ?: return
        val kind = groupKind(group)
        val isSelect = kind == "select"
        val mode = group.optString("mode")
        val selected = group.optString("selected")
        val array = group.optJSONArray("members")
        val items = mutableListOf<String>()
        if (isSelect && array != null) {
            for (i in 0 until array.length()) {
                items.add(array.optString(i))
            }
        }
        members = items
        val rows = if (isSelect) {
            items.map { name ->
                val mark = if (name == selected) "● " else "○ "
                val ms = health[name]
                mark + name + if (ms != null) "  ${ms}ms" else ""
            }
        } else {
            val ms = health[selected]
            val latency = if (ms != null && ms > 0) "${ms}ms" else getString(R.string.proxies_latency_unknown)
            val row = when {
                mode == "manual" -> getString(R.string.proxies_auto_locked, selected, latency)
                kind == "load-balance" -> getString(R.string.proxies_auto_lb, selected, latency)
                else -> getString(R.string.proxies_auto_group, selected, latency)
            }
            listOf(row)
        }
        list.adapter = ArrayAdapter(requireContext(), android.R.layout.simple_list_item_1, rows)
        Log.i(
            "MCLASH_TEST",
            "proxies_bound group_index=$groupIndex kind=$kind mode=$mode " +
                "selected_index=${items.indexOf(selected)} members=${items.size}",
        )
        list.onItemClickListener = AdapterView.OnItemClickListener { _, _, position, _ ->
            if (isSelect) {
                val name = members.getOrNull(position) ?: return@OnItemClickListener
                select(group.optString("name"), position, name)
            } else if (mode == "manual") {
                // 自动组不提供成员选择；仅手动锁定时点击恢复 Auto。
                restoreAuto(group.optString("name"))
            } else {
                android.widget.Toast.makeText(
                    requireContext(),
                    getString(R.string.proxies_auto_already),
                    android.widget.Toast.LENGTH_SHORT,
                ).show()
            }
        }
        status.text = when {
            isSelect -> getString(R.string.proxies_group, group.optString("name"), selected)
            kind == "load-balance" -> getString(R.string.proxies_group_lb, group.optString("name"), selected)
            else -> getString(R.string.proxies_group_auto, group.optString("name"), selected)
        }
        updateBest(group, isSelect)
    }

    private fun updateBest(group: JSONObject, isSelect: Boolean) {
        val bestView = view?.findViewById<TextView>(R.id.proxies_best) ?: return
        if (isSelect) {
            // 手动组不做“最佳节点”展示，避免与手动选择混淆。
            bestView.visibility = View.GONE
            return
        }
        bestView.visibility = View.VISIBLE
        val memberNames = mutableSetOf<String>()
        group.optJSONArray("members")?.let { array ->
            for (i in 0 until array.length()) {
                memberNames.add(array.optString(i))
            }
        }
        val best = health.entries
            .filter { it.key in memberNames && it.value > 0 }
            .minByOrNull { it.value }
        bestView.text = if (best != null) {
            getString(R.string.proxies_best_node, best.key, best.value)
        } else {
            getString(R.string.proxies_best_node_none)
        }
    }

    private fun restoreAuto(group: String) {
        val service = core ?: return
        thread {
            val result = runCatching { service.selectNode(group, AUTO_NODE) }.getOrNull().orEmpty()
            val ok = runCatching { JSONObject(result).optBoolean("ok", false) }.getOrDefault(false)
            Log.i("MCLASH_TEST", "proxies_restore_auto ok=$ok group=$group")
            activity?.runOnUiThread {
                if (ok) {
                    android.widget.Toast.makeText(
                        requireContext(),
                        getString(R.string.proxies_restore_auto_ok),
                        android.widget.Toast.LENGTH_SHORT,
                    ).show()
                    load()
                } else {
                    view?.findViewById<TextView>(R.id.proxies_status)
                        ?.text = getString(R.string.proxies_restore_auto_failed)
                }
            }
        }
    }

    private companion object {
        /// 与 rust/core/src/contract.rs 的 AUTO_NODE 保持一致。
        const val AUTO_NODE = "auto"
    }

    private fun select(group: String, index: Int, name: String) {
        val service = core ?: return
        thread {
            val result = runCatching { service.selectNode(group, name) }.getOrNull().orEmpty()
            val ok = runCatching { JSONObject(result).optBoolean("ok", false) }.getOrDefault(false)
            Log.i("MCLASH_TEST", "proxies_select ok=$ok index=$index")
            if (ok) {
                load()
            } else {
                activity?.runOnUiThread {
                    view?.findViewById<TextView>(R.id.proxies_status)
                        ?.text = getString(R.string.proxies_select_failed)
                }
            }
        }
    }
}
