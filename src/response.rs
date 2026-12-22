use gateway_plugin_sdk::{
    call::middleware::{MiddlewareBodyFrame, MiddlewareBodyFraming, MiddlewareHeader},
    client::{MiddlewareBody, MiddlewareResponse},
};
use serde_json::json;

/// Construct a protocol-appropriate short-circuit error response (never touches upstream).
#[must_use]
pub fn build_rejection_response(
    protocol: &str,
    status: u16,
    message: &str,
    reason: &str,
) -> MiddlewareResponse {
    let body_json = if protocol.eq_ignore_ascii_case("anthropic") {
        json!({
            "type": "error",
            "error": {
                "type": "permission_error",
                "message": message
            }
        })
    } else {
        json!({
            "error": {
                "message": message,
                "type": "invalid_request_error",
                "code": "codex_client_required",
                "reason": reason
            }
        })
    };

    let bytes = serde_json::to_vec(&body_json).unwrap_or_else(|_| {
        b"{\"error\":{\"message\":\"Only official Codex clients are allowed.\",\"type\":\"invalid_request_error\",\"code\":\"codex_client_required\"}}".to_vec()
    });

    let headers = vec![MiddlewareHeader {
        name: "content-type".to_owned(),
        value: b"application/json".to_vec(),
    }];

    let body = MiddlewareBody::from_frames(
        MiddlewareBodyFraming::JsonDocument,
        vec![MiddlewareBodyFrame::new(bytes, true)],
    );

    MiddlewareResponse::direct(protocol.to_owned(), status, headers, body)
}
