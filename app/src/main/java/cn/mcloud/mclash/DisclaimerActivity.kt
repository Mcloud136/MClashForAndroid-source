package cn.mcloud.mclash

import android.content.Intent
import android.os.Bundle
import android.util.Log
import android.widget.Button
import android.widget.CheckBox
import androidx.activity.enableEdgeToEdge
import androidx.appcompat.app.AppCompatActivity
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat

class DisclaimerActivity : AppCompatActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContentView(R.layout.activity_disclaimer)

        ViewCompat.setOnApplyWindowInsetsListener(findViewById(R.id.disclaimer_root)) { view, insets ->
            val bars = insets.getInsets(WindowInsetsCompat.Type.systemBars())
            view.setPadding(bars.left, bars.top, bars.right, bars.bottom)
            WindowInsetsCompat.CONSUMED
        }

        Log.i("MCLASH_TEST", "disclaimer_shown")
        val agreeCheck = findViewById<CheckBox>(R.id.disclaimer_check)
        val agreeButton = findViewById<Button>(R.id.disclaimer_agree)
        val exitButton = findViewById<Button>(R.id.disclaimer_exit)

        agreeCheck.setOnCheckedChangeListener { _, checked ->
            agreeButton.isEnabled = checked
        }
        agreeButton.isEnabled = false

        agreeButton.setOnClickListener {
            Log.i("MCLASH_TEST", "disclaimer_agreed")
            getSharedPreferences(AppPrefs.NAME, MODE_PRIVATE)
                .edit()
                .putInt(AppPrefs.KEY_DISCLAIMER_VERSION, AppPrefs.DISCLAIMER_VERSION)
                .apply()
            startActivity(Intent(this, LoginActivity::class.java))
            finish()
        }
        exitButton.setOnClickListener { finishAffinity() }
    }
}
