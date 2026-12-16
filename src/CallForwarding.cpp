#include "CallForwarding.h"
#include "db/DbHelpers.h"

#include "sip/parse_nameaddr.h"
#include "sip/parse_uri.h"
#include "sip/parse_common.h"

#include <list>

using std::string;

namespace CallForwarding {

void read_settings(const AmArg &t, Settings &s)
{
    s.relay_181_mode_id         = DbAmArg_hash_get_int(t, "aleg_relay_181_mode_id", RELAY_181_DEFAULT);
    s.send_181_on_redirect      = DbAmArg_hash_get_bool(t, "aleg_send_181_on_redirect", false);
    s.redirect_mode_id          = DbAmArg_hash_get_int(t, "bleg_redirect_mode_id", REDIRECT_MODE_CORE);
    s.redirect_diversion_reason = DbAmArg_hash_get_str(t, "bleg_redirect_diversion_reason");
    s.tel_uri_host              = DbAmArg_hash_get_str(t, "bleg_transfer_tel_uri_host");
}

void settings_info(const Settings &s, AmArg &ret)
{
    switch (s.relay_181_mode_id) {
    case RELAY_181_DEFAULT: ret["relay_181_mode"] = "default"; break;
    case RELAY_181_KEEP:    ret["relay_181_mode"] = "keep"; break;
    case RELAY_181_AS_180:  ret["relay_181_mode"] = "as_180"; break;
    default:                ret["relay_181_mode"] = "unknown"; break;
    }
    ret["send_181_on_redirect"] = s.send_181_on_redirect;
    switch (s.redirect_mode_id) {
    case REDIRECT_MODE_CORE:      ret["redirect_mode"] = "core"; break;
    case REDIRECT_MODE_DIVERSION: ret["redirect_mode"] = "diversion"; break;
    default:                      ret["redirect_mode"] = "unknown"; break;
    }
    ret["redirect_diversion_reason"] = s.redirect_diversion_reason;
    ret["tel_uri_host"]              = s.tel_uri_host;
}

static bool is_sip_scheme(const sip_uri &uri)
{
    return uri.scheme == sip_uri::SIP || uri.scheme == sip_uri::SIPS;
}

std::optional<string> redirect_target(const string &contact, const string &tel_host)
{
    if (contact.empty())
        return std::nullopt;

    // first entry of a possibly comma separated Contact list
    std::list<cstring> na_list;
    if (parse_nameaddr_list(na_list, contact.c_str(), static_cast<int>(contact.length())) < 0 || na_list.empty())
        return std::nullopt;

    const cstring &first = na_list.front();
    sip_nameaddr   na;
    const char    *c = first.s;
    if (parse_nameaddr_uri(&na, &c, first.len) < 0)
        return std::nullopt;

    if (na.uri.scheme == sip_uri::TEL) {
        if (!na.uri.user.len || tel_host.empty())
            return std::nullopt;
        return "sip:" + string(na.uri.user.s, na.uri.user.len) + "@" + tel_host;
    }

    if (!is_sip_scheme(na.uri) || !na.uri.host.len)
        return std::nullopt;

    string target(na.addr.s, na.addr.len);

    // drop URI headers: they are not part of a Request-URI (RFC 3261 19.1.5)
    if (auto pos = target.find('?'); pos != string::npos)
        target.resize(pos);

    return target;
}

std::optional<string> diverting_uri(const string &ruri)
{
    sip_uri uri;
    if (parse_uri(&uri, ruri.c_str(), static_cast<int>(ruri.length())) < 0)
        return std::nullopt;

    if (!is_sip_scheme(uri) || !uri.host.len)
        return std::nullopt;

    string ret = uri.scheme == sip_uri::SIPS ? "sips:" : "sip:";
    if (uri.user.len) {
        ret.append(uri.user.s, uri.user.len);
        ret += '@';
    }
    ret.append(uri.host.s, uri.host.len);
    if (uri.port_str.len) {
        ret += ':';
        ret.append(uri.port_str.s, uri.port_str.len);
    }

    return ret;
}

string build_diversion(const string &diverting_uri, const string &reason)
{
    string ret = "<" + diverting_uri + ">";
    ret += ";reason=";
    ret += reason.empty() ? DEFAULT_REDIRECT_DIVERSION_REASON : reason;
    ret += ";counter=1";
    return ret;
}

string escape_for_replacer(const string &value)
{
    string ret;
    ret.reserve(value.size());
    for (const auto c : value) {
        if (c == '\\' || c == '$')
            ret += '\\';
        ret += c;
    }
    return ret;
}

void add_diversion(string &hdrs, const string &diversion)
{
    hdrs = SIP_HDR_DIVERSION ": " + escape_for_replacer(diversion) + "\\r\\n" + hdrs;
}

} // namespace CallForwarding
