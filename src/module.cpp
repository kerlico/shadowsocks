// Shadowsocks module entry point: SIP022 (`ss2022`) and classic AEAD
// (`ss` / `shadowsocks`) inbounds and landings. See docs/architecture.md.

#include "kerlico/module/module.hpp"
#include "inbound.hpp"
#include "ss2022.hpp"

namespace kerlico::modules {

namespace {

using namespace kerlico::modjson;

std::unique_ptr<InboundNode> make_inbound(const InboundSpec& spec, Outbound& outbound,
                                          Stats& stats, std::string& error) {
    std::string method = str(spec.settings, "method");
    auto parsed = ss2022::parse_method(method);
    if (!parsed.has_value()) {
        error = "unknown method";
        return nullptr;
    }
    if (spec.protocol == "ss2022" && parsed->is_classic()) {
        error = "ss2022 nodes need a 2022-blake3 method";
        return nullptr;
    }
    auto inbound = std::make_unique<Ss2022Inbound>(spec.tag, outbound, stats, method);
    std::string server_key = str(spec.settings, "serverKey", "password");
    if (!server_key.empty() && (spec.accounts_external || !spec.accounts.empty())) {
        inbound->set_server_key(server_key);
    } else if (!server_key.empty()) {
        inbound->add_user({spec.tag + "@" + spec.protocol, server_key});
    }
    for (const auto& account : spec.accounts) {
        std::string pw = account.password.empty() ? str(account.fields, "key") : account.password;
        inbound->add_user({account.email, pw});
    }
    if (!inbound->listen(spec.listen, spec.port, transport(spec.settings))) {
        error = "listen failed";
        return nullptr;
    }
    Ss2022Inbound* ptr = inbound.get();
    UserOps ops;
    ops.add = [ptr](const std::string& email, const Settings& s) {
        return ptr->add_user({email, setting(s, "password", "key")});
    };
    ops.remove = [ptr](const std::string& email) { return ptr->remove_user(email); };
    return std::make_unique<OwnedInboundNode<Ss2022Inbound>>(std::move(inbound), std::move(ops));
}

LandFn make_landing(const LandingSpec& spec, std::string& error) {
    Ss2022LandingConfig cfg;
    cfg.address = spec.address;
    cfg.port = spec.port;
    cfg.method = str(spec.settings, "method");
    cfg.password = str(spec.settings, "password", "key");
    cfg.dns = spec.dns;
    auto parsed = ss2022::parse_method(cfg.method);
    if (!parsed.has_value() || cfg.password.empty() ||
        (spec.protocol == "ss2022" && parsed->is_classic())) {
        error = "invalid method or password";
        return {};
    }
    return make_ss2022_landing(std::move(cfg));
}

}  // namespace

const ProtocolModule& shadowsocks() {
    static const ProtocolModule module{
        "shadowsocks", {"ss2022", "ss", "shadowsocks"}, make_inbound, make_landing};
    return module;
}

}  // namespace kerlico::modules
