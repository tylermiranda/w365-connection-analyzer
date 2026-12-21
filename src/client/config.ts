import type { PluginCheckId } from "../shared/types";

export const REPO_URL = "https://github.com/tylermiranda/w365-connection-analyzer";
export const PAYPAL_TIP_URL = "https://paypal.me/tylermiranda1";
export const PAYPAL_TIP_HANDLE = "paypal.me/tylermiranda1";

export interface EndpointSpec {
  id: string;
  name: string;
  host: string;
  url: string;
  category: "w365_native" | "citrix_gateway";
  protocol: string;
  softCheck?: boolean;
  remediation: string;
  docUrl: string;
}

export const DOC_LINKS = {
  w365Network:
    "https://learn.microsoft.com/en-us/windows-365/enterprise/requirements-network",
  w365Shortpath:
    "https://learn.microsoft.com/en-us/azure/virtual-desktop/rdp-shortpath",
  windowsApp:
    "https://learn.microsoft.com/en-us/windows-app/overview",
  citrixRendezvous:
    "https://docs.citrix.com/en-us/citrix-daas/hdx-transport/rendezvous-protocol/rendezvous-v2.html",
  citrixHdxDirect:
    "https://docs.citrix.com/en-us/citrix-daas/hdx-transport/hdx-direct.html",
  citrixGatewayPops:
    "https://docs.citrix.com/en-us/citrix-gateway-service/system-requirements.html",
  citrixHdxPlusW365:
    "https://docs.citrix.com/en-us/citrix-daas/hdx-plus-for-windows-365.html",
  zoomVdi:
    "https://support.zoom.com/hc/en/article?id=zm_kb&sysparm_article=KB0063824",
  teamsSlimCore:
    "https://learn.microsoft.com/en-us/microsoftteams/vdi-2",
  webexVdi:
    "https://help.webex.com/en-us/article/ng7b9m5/Webex-App-%7C-VDI-release-notes",
  controlUpRemoteDx:
    "https://support.controlup.com/docs/remote-dx-overview",
  turnstilePrivacy:
    "https://www.cloudflare.com/turnstile-privacy-policy/",
} as const;

export interface PluginCheckMeta {
  id: PluginCheckId;
  label: string;
  shortLabel: string;
  defaultEnabled: boolean;
  description: string;
  docUrl: string;
}

export const PLUGIN_CHECK_META: readonly PluginCheckMeta[] = [
  {
    id: "zoom",
    label: "Zoom VDI Plugin",
    shortLabel: "Zoom VDI",
    defaultEnabled: true,
    description: "Checks Zoom VDI Universal Plugin install, version, AVD/Citrix hooks, and VDA allow-list.",
    docUrl: DOC_LINKS.zoomVdi,
  },
  {
    id: "teams",
    label: "Teams SlimCore (VDI 2.0)",
    shortLabel: "Teams SlimCore",
    defaultEnabled: true,
    description: "Checks SlimCore MSIX/staging readiness, Windows App / Citrix plugin min versions, and VDA channels.",
    docUrl: DOC_LINKS.teamsSlimCore,
  },
  {
    id: "webex",
    label: "Webex VDI Plugin",
    shortLabel: "Webex VDI",
    defaultEnabled: false,
    description: "Checks Cisco Webex VDI thin-client plugin, AVD/Citrix hooks, and VDA NativeVDI registry.",
    docUrl: DOC_LINKS.webexVdi,
  },
  {
    id: "remotedx",
    label: "ControlUp RemoteDX",
    shortLabel: "RemoteDX",
    defaultEnabled: false,
    description: "Checks ControlUp RemoteDX (cuepux.dll / CUEPUX-Plugin.dll) and Citrix CUEPUX virtual channel.",
    docUrl: DOC_LINKS.controlUpRemoteDx,
  },
] as const;

export const THRESHOLDS = {
  edgeRttGoodMs: 55,
  edgeRttWarnMs: 130,
  endpointGoodMs: 300,
  endpointWarnMs: 700,
  jitterGoodMs: 15,
  jitterWarnMs: 35,
  downloadGoodMbps: 25,
  downloadWarnMbps: 10,
  gatewayRttGoodMs: 5,
  gatewayRttWarnMs: 20,
  wifiSignalGoodPct: 65,
  wifiSignalWarnPct: 40,
  minEdtMtu: 1400,
  idealMtu: 1472,
  scoreReady: 80,
  scoreDegraded: 55,
} as const;

export const W365_BROWSER_ENDPOINTS: EndpointSpec[] = [
  {
    id: "B-W365-ENTRA",
    name: "Microsoft Entra ID Auth",
    host: "login.microsoftonline.com",
    url: "https://login.microsoftonline.com/favicon.ico",
    category: "w365_native",
    protocol: "TCP 443",
    remediation:
      "Allow outbound TCP 443 to login.microsoftonline.com and bypass SSL inspection on authentication flows.",
    docUrl: DOC_LINKS.w365Network,
  },
  {
    id: "B-W365-RDWEB",
    name: "Windows 365 Web Feed",
    host: "rdweb.wvd.microsoft.com",
    url: "https://rdweb.wvd.microsoft.com/api/health",
    category: "w365_native",
    protocol: "TCP 443",
    remediation:
      "Allow outbound TCP 443 to *.wvd.microsoft.com without TLS/SSL decryption.",
    docUrl: DOC_LINKS.w365Network,
  },
  {
    id: "B-W365-RDBROKER",
    name: "AVD / W365 Connection Broker",
    host: "rdbroker.wvd.microsoft.com",
    url: "https://rdbroker.wvd.microsoft.com/api/health",
    category: "w365_native",
    protocol: "TCP 443",
    remediation:
      "Allow outbound TCP 443 to rdbroker.wvd.microsoft.com and bypass proxy authentication.",
    docUrl: DOC_LINKS.w365Network,
  },
  {
    id: "B-W365-GATEWAY",
    name: "Azure Front Door RD Gateway",
    host: "afdfp-rdgateway-r1.wvd.microsoft.com",
    url: "https://afdfp-rdgateway-r1.wvd.microsoft.com/api/health",
    category: "w365_native",
    protocol: "TCP 443",
    remediation:
      "Allow outbound TCP 443 to *.wvd.microsoft.com and exclude from Zscaler / SWG TLS inspection to prevent session resets.",
    docUrl: DOC_LINKS.w365Network,
  },
  {
    id: "B-W365-PORTAL",
    name: "Windows App Web Portal",
    host: "windows.cloud.microsoft",
    url: "https://windows.cloud.microsoft/",
    category: "w365_native",
    protocol: "TCP 443",
    remediation:
      "Allow outbound TCP 443 to windows.cloud.microsoft and windows365.microsoft.com.",
    docUrl: DOC_LINKS.windowsApp,
  },
  {
    id: "B-W365-TELEMETRY",
    name: "Microsoft Client Telemetry",
    host: "browser.events.data.microsoft.com",
    url: "https://browser.events.data.microsoft.com/OneCollector/1.0/",
    category: "w365_native",
    protocol: "TCP 443",
    softCheck: true,
    remediation:
      "Often blocked by browser tracking protection or Pi-hole; this does not block Cloud PC sign-in.",
    docUrl: DOC_LINKS.w365Network,
  },
];

export const CITRIX_BROWSER_ENDPOINTS: EndpointSpec[] = [
  {
    id: "B-CTX-ACCOUNTS",
    name: "Citrix Cloud Accounts Auth",
    host: "accounts.cloud.com",
    url: "https://accounts.cloud.com/",
    category: "citrix_gateway",
    protocol: "TCP 443",
    remediation:
      "Allow outbound TCP 443 to accounts.cloud.com and citrix.cloud.com.",
    docUrl: DOC_LINKS.citrixGatewayPops,
  },
  {
    id: "B-CTX-WORKSPACE",
    name: "Citrix Workspace Service",
    host: "workspace.cloud.com",
    url: "https://workspace.cloud.com/",
    category: "citrix_gateway",
    protocol: "TCP 443",
    remediation:
      "Allow outbound TCP 443 to workspace.cloud.com and *.cloud.com.",
    docUrl: DOC_LINKS.citrixGatewayPops,
  },
  {
    id: "B-CTX-POP-GLOBAL",
    name: "Citrix Gateway Service PoP",
    host: "global.g.nssvc.net",
    url: "https://global.g.nssvc.net/",
    category: "citrix_gateway",
    protocol: "TCP 443",
    remediation:
      "Allow outbound TCP 443 and UDP 443 (EDT) to *.g.nssvc.net (plus *.akadns.net for recursive PoP DNS) and bypass TLS inspection.",
    docUrl: DOC_LINKS.citrixRendezvous,
  },
  {
    id: "B-CTX-POP-SC",
    name: "Citrix Service Continuity PoP",
    host: "global-s.g.nssvc.net",
    url: "https://global-s.g.nssvc.net/",
    category: "citrix_gateway",
    protocol: "TCP 443",
    remediation:
      "Allow outbound TCP 443 and UDP 443 (EDT) to global-s.g.nssvc.net (*.nssvc.net) without SSL inspection.",
    docUrl: DOC_LINKS.citrixGatewayPops,
  },
];

export const CITRIX_HDX_DIRECT_STUN_SERVERS = [
  { url: "stun:stun.cloud.com:3478", host: "stun.cloud.com:3478", primary: true },
  { url: "stun:stun.cloudflare.com:3478", host: "stun.cloudflare.com:3478", primary: false },
  { url: "stun:stun.l.google.com:19302", host: "stun.l.google.com:19302", primary: false },
] as const;

export const SATELLITE_ISP_PATTERNS = [
  /starlink/i,
  /spacex/i,
  /viasat/i,
  /hughes/i,
  /gogo/i,
  /intelsat/i,
  /panasonic avionics/i,
  /inmarsat/i,
  /iridium/i,
  /oneweb/i,
];
