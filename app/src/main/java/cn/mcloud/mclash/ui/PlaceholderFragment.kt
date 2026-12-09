package cn.mcloud.mclash.ui

import android.os.Bundle
import android.view.View
import android.widget.TextView
import androidx.annotation.StringRes
import androidx.fragment.app.Fragment
import cn.mcloud.mclash.R

class PlaceholderFragment : Fragment(R.layout.fragment_placeholder) {
    override fun onViewCreated(view: View, savedInstanceState: Bundle?) {
        super.onViewCreated(view, savedInstanceState)
        val titleRes = requireArguments().getInt(ARG_TITLE)
        view.findViewById<TextView>(R.id.placeholder_title).setText(titleRes)
    }

    companion object {
        private const val ARG_TITLE = "title"

        fun newInstance(@StringRes titleRes: Int): PlaceholderFragment =
            PlaceholderFragment().apply {
                arguments = Bundle().apply { putInt(ARG_TITLE, titleRes) }
            }
    }
}
