#include <mach/message.h>
#include <stddef.h>
#include <sys/socket.h>
#include <sys/un.h>

// The caller owns the connected descriptor and an aligned audit_token_t
// for the duration of these synchronous calls. The peer address and token
// are used only after the kernel reports their family and exact size.
static inline int peko_capture_peer_token(int fd, audit_token_t *token)
{
    struct sockaddr_storage peer;
    socklen_t peer_len = sizeof(peer);
    if (getpeername(fd, (struct sockaddr *)&peer, &peer_len) != 0 ||
        peer_len < offsetof(struct sockaddr_storage, ss_family) + sizeof(peer.ss_family) ||
        peer.ss_family != AF_UNIX) {
        return 0;
    }
    socklen_t token_len = sizeof(*token);
    return getsockopt(fd, SOL_LOCAL, LOCAL_PEERTOKEN, token, &token_len) == 0 &&
        token_len == sizeof(*token);
}
