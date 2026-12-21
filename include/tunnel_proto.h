#ifndef TUNNEL_PROTO_H
#define TUNNEL_PROTO_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/// Return the tunnel-proto crate version string (static, do not free).
const char *tunnel_proto_version(void);

/// Validate a Shadowsocks 2022 method name (e.g. "2022-blake3-aes-128-gcm").
/// Returns 0 if valid, -1 otherwise.
int32_t tunnel_proto_ss2022_validate_method(const char *method);

#ifdef __cplusplus
}
#endif

#endif /* TUNNEL_PROTO_H */
