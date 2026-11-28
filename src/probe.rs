use serde_json::{json, Value};

use crate::{
    error::{failure, ErrorKind},
    profile, Result,
};

pub(crate) fn answer_probe(code: &str) -> Result<Value> {
    let has = |parts: &[&str]| parts.iter().all(|part| code.contains(part));
    let value = match code {
        _ if has(&["getSensorI"]) || has(&["SensorApiN"]) || has(&["orientationSensor"]) => {
            json!(profile::SENSOR)
        }
        _ if has(&["getAudioFp"]) => json!(profile::AUDIO_FP),
        _ if has(&["getFonts"]) => json!([] as [String; 0]),
        _ if has(&["getMaxTouc"]) => json!(0),
        _ if has(&["getTouchEv"]) || has(&["getTouchSt"]) => json!(false),
        _ if has(&["getWebglFp"]) => json!(profile::WEBGL_FP),
        _ if has(&["getWebglAn", "anisotr"]) => json!(16),
        _ if has(&["getWebglAn", "antialias"]) => json!(true),
        _ if has(&["getCanvasF"]) => json!(profile::CANVAS_FP),
        _ if has(&["getCanvasW"]) => json!(true),
        _ if has(&["getColorDe"]) => json!(24),
        _ if has(&["getCpuClas"]) => json!("not available"),
        _ if has(&["getDeviceM"]) => json!(32),
        _ if has(&["getPixelRa"]) => json!(1),
        _ if has(&["getAdBlock"]) => json!(false),
        _ if has(&["getHardwar"]) => json!(8),
        _ if has(&["getLanguag"]) => json!(profile::LANGUAGES),
        _ if has(&["getPlatfor"]) => json!("Win32"),
        _ if has(&["getPluginN"]) => json!(profile::PLUGINS),
        _ if has(&["getUserAge"]) => json!(profile::USER_AGENT),
        _ if has(&["getHasLied", "Languages"]) => json!(false),
        _ if has(&["getScreenR", "availHeigh"]) => json!(1080),
        _ if has(&["getScreenR", "availWidth"]) => json!(1920),
        _ if has(&["getScreenR", "efaultHeigh"]) => json!(1080),
        _ if has(&["getScreenR", "efaultWidt"]) => json!(1920),
        _ if has(&["getScreenR", "height"]) => json!(1080),
        _ if has(&["getScreenR", "width"]) => json!(1920),
        _ if has(&["isWebDrive"]) || has(&["getAttribu"]) => json!(false),
        _ if has(&["innerWidth"]) || has(&["screenX"]) || has(&["getHasLied"]) => json!(false),
        _ => return Err(failure(ErrorKind::Unsupported, "probe")),
    };
    Ok(value)
}

#[cfg(test)]
mod tests {
    #[test]
    fn probes_match_profile() {
        assert_eq!(
            super::answer_probe("var a=['getUserAge']").unwrap(),
            super::profile::USER_AGENT
        );
        assert_eq!(super::answer_probe("var a=['getColorDe']").unwrap(), 24);
        assert_eq!(
            super::answer_probe("var a=['getScreenR', 'availWidth']").unwrap(),
            1920
        );
        assert_eq!(
            super::answer_probe("var a=['getWebglAn', 'antialias']").unwrap(),
            true
        );
    }

    #[test]
    fn unknown_probe_fails_closed() {
        assert_eq!(
            super::answer_probe("var a=['mystery']").unwrap_err().kind,
            super::ErrorKind::Unsupported
        );
    }
}
