pub const USER_AGENT: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/150.0.0.0 Safari/537.36";
pub const PROFILE_ID: &str = "ddosguard-js-challenge-2026-11-experimental";
pub const CHALLENGE_BASE_PATH: &str = "/.well-known/ddos-guard";
pub const BODY_LIMIT: usize = 1 << 20;

pub const SENSOR: [&str; 6] = [
    "orientationSensor",
    "accelerometer",
    "gravitySensor",
    "gyroscope",
    "linearAccelerationSensor",
    "relativeOrientationSensor",
];
pub const LANGUAGES: [&str; 3] = ["en-US", "en-US", "en"];
pub const PLUGINS: [&str; 5] = [
    "PDF Viewer",
    "Chrome PDF Viewer",
    "Chromium PDF Viewer",
    "Microsoft Edge PDF Viewer",
    "WebKit built-in PDF",
];
pub const AUDIO_FP: &str = "124.04347527516074";
pub const CANVAS_FP: &str = "ec4ac200cecad4988a0bc32890e39073";
pub const WEBGL_FP: &str = "c96057059e7d2df44e3f816de7f0e052";
pub const WEBGL_GPU: &str =
    "Google Inc. (Intel)~ANGLE (Intel, Intel(R) UHD Graphics 620 Direct3D11 vs_5_0 ps_5_0, D3D11)";
pub const WEBGL_VENDOR: &str = "Google Inc. (Intel)";
pub const FINGERPRINT_PNG: &str = "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR4nGNiYAAAAAkAAxkR2eQAAAAASUVORK5CYII=";

pub fn fingerprint_body() -> crate::Result<Vec<u8>> {
    let plugins: Vec<_> = PLUGINS
        .iter()
        .map(|name| {
            serde_json::json!([
                name,
                "Portable Document Format",
                [["application/pdf", "pdf"], ["text/pdf", "pdf"]]
            ])
        })
        .collect();
    let body = serde_json::json!({
        "_geo": true,
        "_sensor": {"gyroscope": true, "accelerometer": true, "magnetometer": false, "absorient": true, "relorient": true},
        "userAgent": "Windows_10_Blink_Chrome_undefined",
        "webdriver": false,
        "language": LANGUAGES[0],
        "colorDepth": 24,
        "deviceMemory": 32,
        "pixelRatio": 1,
        "hardwareConcurrency": 8,
        "screenResolution": [1080, 1920],
        "availableScreenResolution": [1080, 1920],
        "timezoneOffset": 0,
        "timezone": "UTC",
        "sessionStorage": true,
        "localStorage": true,
        "indexedDb": true,
        "addBehavior": false,
        "openDatabase": false,
        "cpuClass": "not available",
        "platform": "Win32",
        "doNotTrack": "not available",
        "plugins": plugins,
        "canvas": ["canvas winding:yes", format!("canvas fp:{FINGERPRINT_PNG}")],
        "webgl": [FINGERPRINT_PNG, "extensions:ANGLE_instanced_arrays", "webgl max anisotropy:16", "webgl antialiasing:yes", &format!("webgl unmasked vendor:{WEBGL_VENDOR}"), &format!("webgl unmasked renderer:{WEBGL_GPU}"), "webgl vendor:WebKit", "webgl renderer:WebKit WebGL"],
        "webglVendorAndRenderer": WEBGL_GPU,
        "adBlock": false,
        "hasLiedLanguages": false,
        "hasLiedResolution": false,
        "hasLiedOs": false,
        "hasLiedBrowser": false,
        "touchSupport": [0, false, false],
        "fonts": [],
        "audio": AUDIO_FP,
        "enumerateDevices": [],
        "context": "free_splash",
        "newFp": {
            "sensor": SENSOR,
            "userAgent": USER_AGENT,
            "isWebDriver": false,
            "languages": LANGUAGES,
            "colorDepth": 24,
            "deviceMemory": 32,
            "pixelRatio": 1,
            "hardwareConcurrency": 8,
            "cpuClass": "not available",
            "platform": "Win32",
            "adBlock": false,
            "fonts": [],
            "audioFp": AUDIO_FP,
            "canvasFp": CANVAS_FP,
            "canvasWinding": true,
            "hasLiedLanguages": false,
            "hasLiedResolution": false,
            "maxTouchPoints": 0,
            "plugins": PLUGINS,
            "availableHeight": 1080,
            "availableWidth": 1920,
            "defaultHeight": 1080,
            "defaultWidth": 1920,
            "touchSupportEvent": false,
            "touchSupportStart": false,
            "webglAnisotropy": 16,
            "webglAntialiasing": true,
            "webglFp": WEBGL_FP,
            "webglGPU": WEBGL_GPU,
            "webglVendor": WEBGL_VENDOR
        }
    });
    serde_json::to_vec(&body)
        .map_err(|_| crate::error::failure(crate::ErrorKind::ProtocolError, "fingerprint"))
}

#[cfg(test)]
mod tests {
    #[test]
    fn fingerprint_has_consistent_identity() {
        let raw = super::fingerprint_body().unwrap();
        let body: serde_json::Value = serde_json::from_slice(&raw).unwrap();
        assert_eq!(body["context"], "free_splash");
        assert_eq!(body["newFp"]["userAgent"], super::USER_AGENT);
        assert_eq!(body["newFp"]["platform"], "Win32");
        assert_eq!(body["newFp"]["canvasFp"], super::CANVAS_FP);
        assert_eq!(body["newFp"]["webglAnisotropy"], 16);
    }
}
