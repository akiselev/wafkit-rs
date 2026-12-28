// Keep the original module path for the full client; the implementation is
// shared with the passive, independently buildable detector package.
pub use wafkit_detector::{detect, detect_response, Detection, Family, State};
