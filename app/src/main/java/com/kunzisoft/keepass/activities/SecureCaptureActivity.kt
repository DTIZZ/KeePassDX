/*
 * Personal fork addition (DTIZZ/KeePassDX): QR scanner screen that is hidden
 * from screenshots, screen recording and the recent apps view (FLAG_SECURE),
 * because the QR code it shows contains the one-time code secret.
 * Follows the app's own "screenshot mode" setting, like the rest of KeePassDX.
 *
 * This file is part of KeePassDX and is licensed under the GPL v3 or later.
 */
package com.kunzisoft.keepass.activities

import android.os.Bundle
import com.journeyapps.barcodescanner.CaptureActivity
import com.kunzisoft.keepass.settings.PreferencesUtil
import com.kunzisoft.keepass.utils.AppUtil

class SecureCaptureActivity : CaptureActivity() {

    override fun onCreate(savedInstanceState: Bundle?) {
        // Set before the camera preview is created so no frame is ever exposed
        AppUtil.setScreenshotMode(window, PreferencesUtil.isScreenshotModeEnabled(this))
        super.onCreate(savedInstanceState)
    }
}
