#pragma once

#include "AmArg.h"

#include <string>
#include <optional>

/* Helpers for call forwarding done by Yeti itself: following a 3xx redirect
 * from the termination side with a Diversion header (RFC 5806) and telling the
 * originator with 181 Call Is Being Forwarded. */
namespace CallForwarding {

#define SIP_REPLY_CALL_IS_BEING_FORWARDED "Call Is Being Forwarded"
#define SIP_REPLY_REDIRECT_NOT_ALLOWED    "Redirect is not allowed"
#define SIP_HDR_DIVERSION                 "Diversion"
#define DEFAULT_REDIRECT_DIVERSION_REASON "unconditional"

// 181 Call Is Being Forwarded towards the originator (origination gateway)
enum Relay181ModeId {
    RELAY_181_DEFAULT = 0, // relay; turned into 180 with the other 18x when early media is suppressed
    RELAY_181_KEEP    = 1, // relay as 181, also when early media is suppressed (SDP removed)
    RELAY_181_AS_180  = 2  // relay as 180 Ringing
};

// 301/302 from the termination side (bleg_max_30x_redirects > 0)
enum RedirectModeId {
    REDIRECT_MODE_CORE      = 0, // SEMS core re-sends the same INVITE to the Contact
    REDIRECT_MODE_DIVERSION = 1  // Yeti follows the redirect with a new B leg and a Diversion header
};

/* Gateway settings, from the routing profile (switch22.callprofile_ty).
 * Missing or NULL fields (older database) keep the old behaviour. */
struct Settings {
    // origination gateway
    int  relay_181_mode_id    = RELAY_181_DEFAULT;
    bool send_181_on_redirect = false; // send own 181 when Yeti follows a redirect

    // termination gateway
    int         redirect_mode_id = REDIRECT_MODE_CORE;
    std::string redirect_diversion_reason; // reason of the Diversion added when the 3xx carries none
    std::string tel_uri_host;              // host for a tel: Contact (transfer_tel_uri_host)
};

void read_settings(const AmArg &profile_row, Settings &settings);
void settings_info(const Settings &settings, AmArg &ret);

/* Redirect target from the Contact of a 3xx reply: the URI of the first
 * contact, without URI headers ('?...'). A tel: contact becomes
 * sip:<number>@<tel_host> (nullopt if tel_host is empty). nullopt also if the
 * Contact cannot be parsed or has another scheme. */
std::optional<std::string> redirect_target(const std::string &contact, const std::string &tel_host);

/* URI of the diverting party for the Diversion header: the R-URI that was
 * redirected, reduced to scheme, user, host and port (no parameters). */
std::optional<std::string> diverting_uri(const std::string &ruri);

/* Diversion header value for a redirect: <uri>;reason=<reason>;counter=1 */
std::string build_diversion(const std::string &diverting_uri, const std::string &reason);

/* Escape a value received from the network ('\\' and '$') before it is put into a
 * routing profile header: profile headers go through parameter replacement. */
std::string escape_for_replacer(const std::string &value);

/* Add a Diversion to routing profile headers (not evaluated yet: header lines
 * separated by the escaped CRLF) above the ones already there: the newest
 * diversion goes first (RFC 5806 section 4). */
void add_diversion(std::string &hdrs, const std::string &diversion);

/* true for the redirect codes Yeti follows (301, 302) */
inline bool is_followed_redirect_code(unsigned int code)
{
    return code == 301 || code == 302;
}

} // namespace CallForwarding
