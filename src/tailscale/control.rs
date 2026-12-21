//! Tailscale TS2021 控制面协议数据结构（兼容官方 Tailscale 与自建 Headscale）。

use std::collections::HashMap;

use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct RegisterRequest {
    pub version: u32,
    pub node_key: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub old_node_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auth: Option<RegisterAuth>,
    pub hostinfo: HostInfo,
    #[serde(default)]
    pub followup: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct RegisterAuth {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auth_key: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct HostInfo {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    #[serde(rename = "OS", skip_serializing_if = "Option::is_none")]
    pub os: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct RegisterResponse {
    #[serde(default)]
    pub user: Option<serde_json::Value>,
    #[serde(default)]
    pub login: Option<serde_json::Value>,
    #[serde(default)]
    pub node_key_expired: bool,
    #[serde(default)]
    pub machine_authorized: bool,
    #[serde(default)]
    pub auth_url: String,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct MapRequest {
    pub version: u32,
    pub node_key: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disco_key: Option<String>,
    pub stream: bool,
    pub endpoints: Vec<String>,
    pub hostinfo: HostInfo,
    #[serde(rename = "OmitPeers")]
    pub omit_peers: bool,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct MapResponse {
    #[serde(default)]
    pub keep_alive: bool,
    #[serde(default)]
    pub node: Option<NodeInfo>,
    #[serde(default)]
    pub peers: Vec<PeerInfo>,
    #[serde(rename = "DERPMap", default)]
    pub derp_map: Option<DerpMap>,
    #[serde(rename = "DNSConfig", default)]
    pub dns_config: Option<DnsConfig>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct NodeInfo {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub addresses: Vec<String>,
    #[serde(rename = "HomeDERP", default)]
    pub home_derp: u32,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct PeerInfo {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub key: String,
    #[serde(default)]
    pub disco_key: String,
    #[serde(default)]
    pub addresses: Vec<String>,
    #[serde(rename = "AllowedIPs", default)]
    pub allowed_ips: Vec<String>,
    #[serde(default)]
    pub endpoints: Vec<String>,
    #[serde(rename = "HomeDERP", default)]
    pub home_derp: u32,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct DerpMap {
    #[serde(default)]
    pub regions: HashMap<String, DerpRegion>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct DerpRegion {
    #[serde(rename = "RegionID", default)]
    pub region_id: u32,
    #[serde(default)]
    pub region_code: String,
    #[serde(default)]
    pub nodes: Vec<DerpNode>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct DerpNode {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub host_name: String,
    #[serde(rename = "DERPPort", default)]
    pub derp_port: u16,
    #[serde(rename = "IPv4", default)]
    pub ipv4: String,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct DnsConfig {
    #[serde(default)]
    pub resolvers: Vec<DnsResolver>,
    #[serde(default)]
    pub domains: Vec<String>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct DnsResolver {
    #[serde(default)]
    pub addr: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_sample_map_response() {
        let json = r#"{
            "Node": {"Name": "iphone.tailnet.ts.net.", "Addresses": ["100.64.0.10/32"], "HomeDERP": 1},
            "Peers": [{"Name": "nas.tailnet.ts.net.", "Key": "nodekey:0000", "Addresses": ["100.64.0.2/32"], "AllowedIPs": ["100.64.0.2/32"], "HomeDERP": 1}],
            "DERPMap": {"Regions": {"1": {"RegionID": 1, "RegionCode": "nyc", "Nodes": [{"Name": "1a", "HostName": "derp1.tailscale.com", "DERPPort": 443}]}}}
        }"#;
        let resp: MapResponse = serde_json::from_str(json).unwrap();
        assert_eq!(resp.node.unwrap().addresses[0], "100.64.0.10/32");
        assert_eq!(resp.peers.len(), 1);
        assert_eq!(resp.derp_map.unwrap().regions["1"].nodes[0].host_name, "derp1.tailscale.com");
    }
}
