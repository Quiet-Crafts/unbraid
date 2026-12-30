package app.unbraid

import android.app.Activity
import android.content.Context
import android.content.Intent
import android.content.pm.ActivityInfo
import android.content.res.Configuration
import android.os.SystemClock
import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.uiautomator.By
import androidx.test.uiautomator.BySelector
import androidx.test.uiautomator.UiDevice
import androidx.test.uiautomator.UiObject2
import androidx.test.uiautomator.Until
import app.unbraid.data.DIRECT
import app.unbraid.ui.Onboarding
import org.junit.Assert.assertTrue
import org.junit.Test

class LandscapeFixtureActivity : Activity()

class AppsLandscapeTest {
    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val device = UiDevice.getInstance(instrumentation)

    private fun find(selector: BySelector): UiObject2 =
        checkNotNull(device.wait(Until.findObject(selector), 5000)) { "Missing control: $selector" }

    @Test
    fun shortLandscapeCanScrollToAnApp() {
        device.setOrientationLeft()
        try {
            val context = instrumentation.targetContext
            instrumentation.runOnMainSync {
                Onboarding.init(context)
                Onboarding.acceptTerms(false)
                Onboarding.leak(3)
                context.getSharedPreferences("unbraid_ui", Context.MODE_PRIVATE).edit()
                    .putBoolean("disclosure_accepted", true).apply()
            }
            // A clean install opens on the sign-in page, without the Apps tab: use the app without a provider, as "Tailscale only" does.
            Unbraid.store.update { if (it.untouched) it.copy(home = it.home.copy(tailscale = true), routes = emptyList(), defaultRoute = DIRECT) else it }
            val activity = instrumentation.startActivitySync(
                Intent(context, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            )
            instrumentation.runOnMainSync {
                activity.requestedOrientation = ActivityInfo.SCREEN_ORIENTATION_LANDSCAPE
            }
            val deadline = SystemClock.uptimeMillis() + 5000
            while (context.resources.configuration.orientation != Configuration.ORIENTATION_LANDSCAPE &&
                SystemClock.uptimeMillis() < deadline) {
                SystemClock.sleep(50)
            }
            val configuration = context.resources.configuration
            assertTrue("Expected a short landscape viewport, got ${configuration.screenWidthDp}x${configuration.screenHeightDp}dp",
                configuration.orientation == Configuration.ORIENTATION_LANDSCAPE && configuration.screenHeightDp < 480)
            find(By.text("Rules")).click()
            val search = By.clazz("android.widget.EditText")
            find(search).click()
            device.waitForIdle()
            find(search).text = instrumentation.context.packageName
            device.waitForIdle()

            val appRow = By.clickable(true).hasDescendant(By.text("Landscape test fixture"))
            var typing = false
            instrumentation.runOnMainSync {
                typing = activity.window.decorView.rootWindowInsets?.isVisible(android.view.WindowInsets.Type.ime()) == true
            }
            if (typing) {
                assertTrue("The match must show without a swipe", find(By.text("Landscape test fixture")).visibleBounds.height() > 0)
                device.pressBack()
                device.waitForIdle()
            }
            assertReachable(appRow)
            find(appRow).click()
            device.waitForIdle()
            val explain = By.desc("How Landscape test fixture connects")
            assertReachable(explain)
            find(explain).click()
            device.waitForIdle()
            assertReachable(By.textStartsWith("Saved · "), control = false)
            val back = By.text("Back to app routes")
            assertReachable(back)
            find(back).click()
            find(explain)
        } finally {
            device.unfreezeRotation()
        }
    }

    private fun assertReachable(selector: BySelector, control: Boolean = true) {
        val minimumHeight = if (control) 48 * instrumentation.targetContext.resources.displayMetrics.density else 1f
        repeat(5) {
            val row = device.findObject(selector)
            if (row != null && row.visibleBounds.height() >= minimumHeight) return
            val x = device.displayWidth / 2
            val height = device.displayHeight
            device.swipe(x, height * 3 / 4, x, height * 2 / 5, 25)
            device.waitForIdle()
        }
        throw AssertionError("Could not scroll to $selector")
    }
}
