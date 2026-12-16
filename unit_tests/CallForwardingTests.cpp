#include "YetiTest.h"
#include "../src/CallForwarding.h"
#include "../src/SBCCallProfile.h"
#include "../src/ParamReplacer.h"

using namespace CallForwarding;

TEST_F(YetiTest, CallForwardingRedirectTarget)
{
    ASSERT_EQ(redirect_target("<sip:+37060000001@10.0.0.2:5070;transport=udp>", "").value(),
              "sip:+37060000001@10.0.0.2:5070;transport=udp");
    ASSERT_EQ(redirect_target("sip:200@example.com", "").value(), "sip:200@example.com");
    // first contact of a list, nameaddr params are not part of the target
    ASSERT_EQ(redirect_target("\"Fwd\" <sip:300@a.example>;q=0.5;expires=60, <sip:400@b.example>", "").value(),
              "sip:300@a.example");
    // URI headers are dropped
    ASSERT_EQ(redirect_target("<sip:500@c.example?Subject=x>", "").value(), "sip:500@c.example");
    // tel: needs a host
    ASSERT_FALSE(redirect_target("<tel:+37060000002>", "").has_value());
    ASSERT_EQ(redirect_target("<tel:+37060000002>", "gw.example").value(), "sip:+37060000002@gw.example");
    // garbage and other schemes
    ASSERT_FALSE(redirect_target("", "").has_value());
    ASSERT_FALSE(redirect_target("<mailto:a@b>", "x").has_value());
}

TEST_F(YetiTest, CallForwardingDivertingUri)
{
    ASSERT_EQ(diverting_uri("sip:+37052000001@192.0.2.10:5060;user=phone").value(), "sip:+37052000001@192.0.2.10:5060");
    ASSERT_EQ(diverting_uri("sip:100@example.com").value(), "sip:100@example.com");
    ASSERT_EQ(diverting_uri("sips:100@example.com;transport=tls").value(), "sips:100@example.com");
    ASSERT_FALSE(diverting_uri("tel:+100").has_value());
}

TEST_F(YetiTest, CallForwardingDiversion)
{
    ASSERT_EQ(build_diversion("sip:100@example.com", "user-busy"), "<sip:100@example.com>;reason=user-busy;counter=1");
    ASSERT_EQ(build_diversion("sip:100@example.com", ""), "<sip:100@example.com>;reason=unconditional;counter=1");

    ASSERT_EQ(escape_for_replacer("<sip:1@a>;reason=user-busy"), "<sip:1@a>;reason=user-busy");
    ASSERT_EQ(escape_for_replacer("<sip:$H(X)\\r@a>"), "<sip:\\$H(X)\\\\r@a>");

    ASSERT_TRUE(is_followed_redirect_code(301));
    ASSERT_TRUE(is_followed_redirect_code(302));
    ASSERT_FALSE(is_followed_redirect_code(300));
    ASSERT_FALSE(is_followed_redirect_code(305));
    ASSERT_FALSE(is_followed_redirect_code(380));
}

TEST_F(YetiTest, CallForwardingProfileSettings)
{
    Settings s;
    read_settings(AmArg{
                      {         "aleg_relay_181_mode_id",               2 },
                      {      "aleg_send_181_on_redirect",            true },
                      {          "bleg_redirect_mode_id",               1 },
                      { "bleg_redirect_diversion_reason",     "follow-me" },
                      {     "bleg_transfer_tel_uri_host",   "tel.example" },
                      { "bleg_history_info_send_mode_id",               2 }
    },
                  s);
    ASSERT_EQ(s.relay_181_mode_id, RELAY_181_AS_180);
    ASSERT_TRUE(s.send_181_on_redirect);
    ASSERT_EQ(s.redirect_mode_id, REDIRECT_MODE_DIVERSION);
    ASSERT_EQ(s.redirect_diversion_reason, "follow-me");
    ASSERT_EQ(s.tel_uri_host, "tel.example");
    ASSERT_EQ(s.history_info_send_mode_id, HISTORY_INFO_INSTEAD_OF_DIVERSION);

    AmArg info;
    settings_info(s, info);
    ASSERT_EQ(info["relay_181_mode"].asCStr(), string("as_180"));
    ASSERT_EQ(info["redirect_mode"].asCStr(), string("diversion"));
    ASSERT_EQ(info["history_info_send_mode"].asCStr(), string("instead_of_diversion"));

    // NULLs and a database without these fields keep the old behaviour
    AmArg nulls{
        { "aleg_relay_181_mode_id", AmArg() },
        {  "bleg_redirect_mode_id", AmArg() },
        { "bleg_history_info_send_mode_id", AmArg() }
    };
    for (const auto &row : { nulls, AmArg{ { "ruri", "sip:1@a" } } }) {
        Settings d;
        read_settings(row, d);
        ASSERT_EQ(d.relay_181_mode_id, RELAY_181_DEFAULT);
        ASSERT_FALSE(d.send_181_on_redirect);
        ASSERT_EQ(d.redirect_mode_id, REDIRECT_MODE_CORE);
        ASSERT_TRUE(d.redirect_diversion_reason.empty());
        ASSERT_TRUE(d.tel_uri_host.empty());
        ASSERT_EQ(d.history_info_send_mode_id, HISTORY_INFO_NO_SEND);
    }
}

TEST_F(YetiTest, CallForwardingAddDiversion)
{
    // routing headers before evaluation: header lines joined by the escaped CRLF
    string hdrs = "Diversion: <sip:1@a>;reason=user-busy;counter=1\\r\\nDiversion: <tel:2>\\r\\nX-After: 1";

    // a value from the network must not be expanded by the parameter replacer
    add_diversion(hdrs, "<sip:$H(X-Secret)\\r@b>;reason=no-answer");

    ParamReplacerCtx ctx;
    AmSipRequest     req;
    req.hdrs = "X-Secret: secret\r\n";

    ASSERT_EQ(ctx.replaceParameters(hdrs, "append_headers_req", req),
              "Diversion: <sip:$H(X-Secret)\\r@b>;reason=no-answer\r\n"
              "Diversion: <sip:1@a>;reason=user-busy;counter=1\r\nDiversion: <tel:2>\r\nX-After: 1");

    // no headers yet
    string empty;
    add_diversion(empty, "<sip:1@a>;reason=unconditional;counter=1");
    ASSERT_EQ(ctx.replaceParameters(empty, "append_headers_req", req),
              "Diversion: <sip:1@a>;reason=unconditional;counter=1\r\n");
}

TEST_F(YetiTest, CallForwardingHistoryInfo)
{
    // RFC 6044 section 7.1: three diversions (newest first, one header with a list and one more header)
    ASSERT_EQ(history_info({ "<sip:user3@example.com>;reason=unconditional;counter=1;privacy=off, "
                             "<sip:user2@example.com>;reason=user-busy;counter=1;privacy=full",
                             "<sip:user1@example.com>;reason=no-answer;counter=1;privacy=off" },
                           "sip:target@example.com")
                  .value(),
              "<sip:user1@example.com>;index=1,"
              "<sip:user2@example.com;cause=408?Privacy=history>;index=1.1,"
              "<sip:user3@example.com;cause=486>;index=1.1.1,"
              "<sip:target@example.com;cause=302>;index=1.1.1.1");

    // display name kept, tel: becomes a SIP URI at the Request-URI host, unknown reason gives 404
    ASSERT_EQ(history_info({ "\"Office\" <tel:+380441112233>;reason=user-busy", "<sip:100@pbx.example;user=phone>" },
                           "sip:380501112233@10.0.0.1:5060;user=phone")
                  .value(),
              "<sip:100@pbx.example;user=phone>;index=1,"
              "\"Office\" <sip:+380441112233@10.0.0.1;user=phone;cause=404>;index=1.1,"
              "<sip:380501112233@10.0.0.1:5060;user=phone;cause=486>;index=1.1.1");

    // a single Diversion with "deflection", URI headers of the Diversion dropped
    ASSERT_EQ(history_info({ "<sip:200@a.example?X=1>;reason=deflection" }, "sip:300@b.example").value(),
              "<sip:200@a.example>;index=1,<sip:300@b.example;cause=480>;index=1.1");

    ASSERT_FALSE(history_info({}, "sip:300@b.example").has_value());
    ASSERT_FALSE(history_info({ "" }, "sip:300@b.example").has_value());
    ASSERT_FALSE(history_info({ "<mailto:a@b>;reason=user-busy" }, "sip:300@b.example").has_value());

    ASSERT_EQ(string(history_info_send_mode2str(HISTORY_INFO_INSTEAD_OF_DIVERSION)), "instead_of_diversion");
}

TEST_F(YetiTest, CallForwardingApplyHistoryInfo)
{
    const string ruri = "sip:300@b.example";
    const string div  = "<sip:200@a.example>;reason=unconditional;counter=1";
    const string hi   = "<sip:200@a.example>;index=1,<sip:300@b.example;cause=302>;index=1.1";

    // evaluated routing headers and the relayed ones: header lines with CRLF
    {
        // not configured
        string append = "Diversion: " + div + "\r\n", req;
        ASSERT_FALSE(apply_history_info(HISTORY_INFO_NO_SEND, append, req, ruri));
        ASSERT_FALSE(hasHeader(append, "History-Info"));
    }
    {
        // with the Diversion headers from routing, last line without CRLF
        string append = "Diversion: " + div + "\r\nX-Other: 1", req;
        ASSERT_TRUE(apply_history_info(HISTORY_INFO_WITH_DIVERSION, append, req, ruri));
        ASSERT_EQ(append, "Diversion: " + div + "\r\nX-Other: 1\r\nHistory-Info: " + hi + "\r\n");
    }
    {
        // two Diversion headers
        string append = "Diversion: <sip:201@a.example>;reason=user-busy\r\nDiversion: " + div + "\r\n", req;
        ASSERT_TRUE(apply_history_info(HISTORY_INFO_WITH_DIVERSION, append, req, ruri));
        ASSERT_EQ(getHeader(append, "History-Info"),
                  "<sip:200@a.example>;index=1,<sip:201@a.example;cause=302>;index=1.1,"
                  "<sip:300@b.example;cause=486>;index=1.1.1");
    }
    {
        // instead of the Diversion headers: routing's and relayed ones are removed
        string append = "Diversion: " + div + "\r\n", req = "Diversion: <sip:9@c.example>\r\nX-Relayed: 1\r\n";
        ASSERT_TRUE(apply_history_info(HISTORY_INFO_INSTEAD_OF_DIVERSION, append, req, ruri));
        ASSERT_EQ(append, "History-Info: " + hi + "\r\n");
        ASSERT_EQ(req, "X-Relayed: 1\r\n");
    }
    {
        // no Diversion from routing: the relayed one is used
        string append, req = "Diversion: " + div + "\r\n";
        ASSERT_TRUE(apply_history_info(HISTORY_INFO_WITH_DIVERSION, append, req, ruri));
        ASSERT_EQ(append, "History-Info: " + hi + "\r\n");
    }
    {
        // the request already carries History-Info: left alone, Diversion too
        string append = "Diversion: " + div + "\r\n", req = "History-Info: <sip:1@x>;index=1\r\n";
        ASSERT_FALSE(apply_history_info(HISTORY_INFO_INSTEAD_OF_DIVERSION, append, req, ruri));
        ASSERT_EQ(append, "Diversion: " + div + "\r\n");
    }
    {
        // nothing to build from
        string append, req;
        ASSERT_FALSE(apply_history_info(HISTORY_INFO_INSTEAD_OF_DIVERSION, append, req, ruri));
        ASSERT_TRUE(append.empty());
    }
}
