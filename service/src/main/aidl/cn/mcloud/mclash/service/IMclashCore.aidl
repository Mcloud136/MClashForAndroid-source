package cn.mcloud.mclash.service;

interface IMclashCore {
    String version();
    int ping();
    String login(String email, String password, boolean remember);
    String autoLogin();
    String account();
    String refreshAccount();
    String syncSubscription();
    String startCore();
    String stopCore();
    String coreStatus();
    String startVpn();
    String stopVpn();
    String vpnStatus();
    String nodes();
    String selectNode(String group, String node);
    String connections();
    String logout();
    String savedEmail();
}
