import { useEffect, useMemo, useState } from "react";
import {
  ShieldAlert,
  Settings,
  Sliders,
  Shield,
  Database,
  Save,
  Check,
  RefreshCw,
  Download,
  Search,
  CheckCircle2,
  Activity,
  Terminal,
  Filter,
  BookOpen,
  ListChecks,
} from "lucide-react";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import {
  Sheet,
  SheetContent,
  SheetDescription,
  SheetHeader,
  SheetTitle,
} from "@/components/ui/sheet";

type Priority = "Low" | "Medium" | "High";

interface ALERT_SCHEMA {
  primary_key: string;
  timestamp: string;
  sourceIp: string;
  destinationIp: string;
  eventType: string;
  acknowledged: boolean;
  isolationForestScore: number;
  priority: Priority;
  evidence: string;
  mitreId: string;
  mitreTactic: string;
  remediationSteps: string[];
}

interface TelemetryBucket {
  window: string;
  packetsPerSec: number;
  topProtocol: string;
  anomalyPeak: number; // 0 to 100 normalized intensity
  isSpike?: boolean;
}

interface LiveLogEntry {
  id: string;
  timestamp: string;
  source: "SPAN (eth0)" | "SSH Auth";
  srcIp: string;
  dstIp: string;
  protocol: string;
  summary: string;
  flagged?: boolean;
}

interface SentinelConfig {
  anomalyThreshold: number;
  retrainIntervalHours: number;
  enableHybridRules: boolean;
  spanInterface: string;
  enableMitreEnrichment: boolean;
  autoMapSshBruteForce: boolean;
  retentionDays: number;
  pollingSeconds: number;
}

interface MitreTacticInfo {
  id: string;
  name: string;
  description: string;
  keyTechniques: string[];
}

const MITRE_ENTERPRISE_MATRIX: MitreTacticInfo[] = [
  {
    id: "TA0043",
    name: "Reconnaissance",
    description: "Gathering information to plan future operations.",
    keyTechniques: [
      "T1595 Active Scanning",
      "T1592 Gather Victim Host Info",
      "T1589 Gather Victim Identity Info",
    ],
  },
  {
    id: "TA0042",
    name: "Resource Development",
    description: "Establishing resources to support operations.",
    keyTechniques: [
      "T1583 Acquire Infrastructure",
      "T1587 Develop Capabilities",
      "T1588 Obtain Capabilities",
    ],
  },
  {
    id: "TA0001",
    name: "Initial Access",
    description: "Trying to get into your network.",
    keyTechniques: [
      "T1190 Exploit Public-Facing App",
      "T1133 External Remote Services",
      "T1078 Valid Accounts",
    ],
  },
  {
    id: "TA0002",
    name: "Execution",
    description: "Trying to run malicious code.",
    keyTechniques: [
      "T1059 Command & Scripting Interpreter",
      "T1053 Scheduled Task/Job",
      "T1204 User Execution",
    ],
  },
  {
    id: "TA0003",
    name: "Persistence",
    description: "Trying to maintain their foothold.",
    keyTechniques: [
      "T1098 Account Manipulation",
      "T1136 Create Account",
      "T1543 Create/Modify System Process",
    ],
  },
  {
    id: "TA0004",
    name: "Privilege Escalation",
    description: "Trying to gain higher-level permissions.",
    keyTechniques: [
      "T1548 Abuse Elevation Control",
      "T1068 Exploitation for Priv Esc",
      "T1078 Valid Accounts",
    ],
  },
  {
    id: "TA0005",
    name: "Defense Evasion",
    description: "Trying to avoid being detected.",
    keyTechniques: ["T1070 Indicator Removal", "T1036 Masquerading", "T1027 Obfuscated Files/Info"],
  },
  {
    id: "TA0006",
    name: "Credential Access",
    description: "Stealing account names and passwords.",
    keyTechniques: [
      "T1110 Brute Force",
      "T1003 OS Credential Dumping",
      "T1552 Unsecured Credentials",
    ],
  },
  {
    id: "TA0007",
    name: "Discovery",
    description: "Trying to figure out your environment.",
    keyTechniques: [
      "T1046 Network Service Discovery",
      "T1087 Account Discovery",
      "T1018 Remote System Discovery",
    ],
  },
  {
    id: "TA0008",
    name: "Lateral Movement",
    description: "Moving through your environment.",
    keyTechniques: [
      "T1021 Remote Services (SSH/RDP/SMB)",
      "T1570 Lateral Tool Transfer",
      "T1210 Exploitation of Remote Services",
    ],
  },
  {
    id: "TA0009",
    name: "Collection",
    description: "Gathering data of interest to their goal.",
    keyTechniques: [
      "T1560 Archive Collected Data",
      "T1005 Data from Local System",
      "T1074 Data Staged",
    ],
  },
  {
    id: "TA0011",
    name: "Command and Control",
    description: "Communicating with compromised systems to control them.",
    keyTechniques: [
      "T1071 Application Layer Protocol",
      "T1573 Encrypted Channel",
      "T1095 Non-Application Layer Protocol",
    ],
  },
  {
    id: "TA0010",
    name: "Exfiltration",
    description: "Stealing data out of your network.",
    keyTechniques: [
      "T1048 Exfiltration Over Alternative Protocol",
      "T1041 Exfiltration Over C2 Channel",
      "T1567 Exfiltration Over Web Service",
    ],
  },
  {
    id: "TA0040",
    name: "Impact",
    description: "Manipulating, interrupting, or destroying systems and data.",
    keyTechniques: [
      "T1486 Data Encrypted for Impact",
      "T1498 Network Denial of Service",
      "T1489 Service Stop",
    ],
  },
];

const INITIAL_ALERTS: ALERT_SCHEMA[] = [
  {
    primary_key: "ALT-1042",
    timestamp: "2026-12-02 18:14:08",
    sourceIp: "192.168.10.47",
    destinationIp: "192.168.10.5",
    eventType: "SSH Brute Force + Off-Hours Login",
    acknowledged: false,
    isolationForestScore: -0.89,
    priority: "High",
    evidence:
      "42 failed SSH auth attempts for user 'admin' from 192.168.10.47 within 18s on eth0 (SPAN), followed by pubkey login outside baseline window.",
    mitreId: "T1110.001",
    mitreTactic: "Credential Access",
    remediationSteps: [
      "Verify whether the source IP (192.168.10.47) belongs to an authorized administrator or jump host.",
      "Inspect /var/log/auth.log on 192.168.10.5 to confirm which user account accepted the public-key login.",
      "Block 192.168.10.47 at the host firewall or switch ACL if the session is unauthorized.",
      "Revoke compromised SSH keys in ~/.ssh/authorized_keys and enforce Fail2Ban rate limiting.",
    ],
  },
  {
    primary_key: "ALT-1041",
    timestamp: "2026-12-02 17:52:31",
    sourceIp: "10.0.4.112",
    destinationIp: "10.0.4.1",
    eventType: "Anomalous Outbound DNS Volume",
    acknowledged: false,
    isolationForestScore: -0.76,
    priority: "High",
    evidence:
      "Host 10.0.4.112 transmitted 1,840 TXT queries (412 KB payload) in 45s. Isolation Forest flagged packet-size variance 4.3x above 7-day baseline.",
    mitreId: "T1048.003",
    mitreTactic: "Exfiltration",
    remediationSteps: [
      "Inspect queried domain names in DNS resolver logs on 10.0.4.1 for high-entropy subdomains indicative of DNS tunneling.",
      "Isolate host 10.0.4.112 from external DNS resolution while keeping management access intact.",
      "Check running processes and scheduled tasks on 10.0.4.112 for unauthorized DNS clients (e.g., iodine, dnscat2).",
      "Sinkhole the external apex domain on your internal DNS server and document the incident before acknowledging.",
    ],
  },
  {
    primary_key: "ALT-1040",
    timestamp: "2026-12-02 17:19:15",
    sourceIp: "192.168.10.88",
    destinationIp: "192.168.10.0/24",
    eventType: "Internal TCP SYN Port Sweep",
    acknowledged: false,
    isolationForestScore: -0.68,
    priority: "Medium",
    evidence:
      "Sequential TCP SYN probes across ports 22, 80, 443, 445, and 3389 across 38 internal hosts detected via passive SPAN capture.",
    mitreId: "T1046",
    mitreTactic: "Discovery",
    remediationSteps: [
      "Confirm whether 192.168.10.88 is running a scheduled vulnerability scanner (e.g., Nessus, Nmap) or IT asset inventory job.",
      "If unscheduled, check active user sessions and process trees on 192.168.10.88 for scanning binaries.",
      "Restrict lateral east-west port scanning using VLAN segmentation or host firewall rules.",
      "Monitor subsequent alerts for lateral movement attempts (TA0008) originating from 192.168.10.88.",
    ],
  },
  {
    primary_key: "ALT-1039",
    timestamp: "2026-12-02 16:40:02",
    sourceIp: "192.168.10.19",
    destinationIp: "172.217.14.206",
    eventType: "Periodic TLS Beacon Interval",
    acknowledged: true,
    isolationForestScore: -0.54,
    priority: "Low",
    evidence:
      "Consistent 60.0s (+/- 0.2s) outbound TLS ClientHello packets with static JA3 fingerprint detected over a 45-minute window.",
    mitreId: "T1071.001",
    mitreTactic: "Command and Control",
    remediationSteps: [
      "Check SNI and destination IP reputation for 172.217.14.206 to rule out legitimate telemetry or update agents.",
      "Correlate the JA3 TLS fingerprint against known C2 frameworks or standard OS update services.",
      "If unverified, capture a targeted PCAP on 192.168.10.19 and block outbound traffic to the destination.",
    ],
  },
];

const TELEMETRY_WINDOWS: TelemetryBucket[] = [
  { window: "17:15", packetsPerSec: 410, topProtocol: "TCP / HTTPS (71%)", anomalyPeak: 24 },
  { window: "17:25", packetsPerSec: 520, topProtocol: "TCP / HTTPS (68%)", anomalyPeak: 35 },
  { window: "17:35", packetsPerSec: 480, topProtocol: "DNS (54%)", anomalyPeak: 28 },
  { window: "17:45", packetsPerSec: 610, topProtocol: "TCP / HTTPS (66%)", anomalyPeak: 42 },
  {
    window: "17:55",
    packetsPerSec: 1290,
    topProtocol: "DNS TXT (62%)",
    anomalyPeak: 82,
    isSpike: true,
  },
  { window: "18:05", packetsPerSec: 590, topProtocol: "TCP / HTTPS (72%)", anomalyPeak: 31 },
  {
    window: "18:15",
    packetsPerSec: 1540,
    topProtocol: "SSH (58%)",
    anomalyPeak: 94,
    isSpike: true,
  },
  { window: "18:25", packetsPerSec: 640, topProtocol: "TCP / HTTPS (70%)", anomalyPeak: 38 },
];

const INITIAL_LIVE_LOGS: LiveLogEntry[] = [
  {
    id: "LOG-9084",
    timestamp: "18:59:14",
    source: "SPAN (eth0)",
    srcIp: "192.168.10.47",
    dstIp: "192.168.10.5",
    protocol: "SSH",
    summary: "Failed password for invalid user admin port 54122",
    flagged: true,
  },
  {
    id: "LOG-9083",
    timestamp: "18:59:11",
    source: "SPAN (eth0)",
    srcIp: "10.0.4.112",
    dstIp: "10.0.4.1",
    protocol: "DNS",
    summary: "TXT query 418B -> c2-tunnel.telemetry-sync.net",
    flagged: true,
  },
  {
    id: "LOG-9082",
    timestamp: "18:59:08",
    source: "SSH Auth",
    srcIp: "192.168.10.12",
    dstIp: "192.168.10.5",
    protocol: "SSH",
    summary: "Accepted publickey for netadmin from 192.168.10.12",
  },
  {
    id: "LOG-9081",
    timestamp: "18:59:04",
    source: "SPAN (eth0)",
    srcIp: "192.168.10.24",
    dstIp: "142.250.190.78",
    protocol: "TLSv1.3",
    summary: "Application Data 1,420B (TCP 443)",
  },
];

export default function SentinelDashboard() {
  // Settings state
  const [showSettings, setShowSettings] = useState(false);
  const [saved, setSaved] = useState(false);
  const [retraining, setRetraining] = useState(false);
  const [retrainSuccess, setRetrainSuccess] = useState(false);

  const [config, setConfig] = useState<SentinelConfig>({
    anomalyThreshold: -0.65,
    retrainIntervalHours: 24,
    enableHybridRules: true,
    spanInterface: "eth0",
    enableMitreEnrichment: true,
    autoMapSshBruteForce: true,
    retentionDays: 30,
    pollingSeconds: 5,
  });

  // Alert Feed & SQLite Visualization state
  const [alerts, setAlerts] = useState<ALERT_SCHEMA[]>(INITIAL_ALERTS);
  const [selectedAlert, setSelectedAlert] = useState<ALERT_SCHEMA | null>(null);
  const [instructionAlert, setInstructionAlert] = useState<ALERT_SCHEMA | null>(null);
  const [showMitreMatrix, setShowMitreMatrix] = useState(false);

  // Live Telemetry Stream state
  const [liveLogs, setLiveLogs] = useState<LiveLogEntry[]>(INITIAL_LIVE_LOGS);
  const [streamLive, setStreamLive] = useState(true);

  // SQLite Filtering Capabilities state
  const [searchQuery, setSearchQuery] = useState("");
  const [priorityFilter, setPriorityFilter] = useState<"All" | Priority>("All");
  const [onlyUnacknowledged, setOnlyUnacknowledged] = useState(false);

  useEffect(() => {
    if (!streamLive) return;

    const interval = setInterval(
      () => {
        // Ready to wire to FastAPI: fetch("/api/logs/recent")
        const now = new Date().toTimeString().slice(0, 8);
        const samples: Omit<LiveLogEntry, "id" | "timestamp">[] = [
          {
            source: "SPAN (eth0)",
            srcIp: "192.168.10.31",
            dstIp: "192.168.10.1",
            protocol: "DNS",
            summary: "A query -> internal-ntp.corp.local (64B)",
          },
          {
            source: "SSH Auth",
            srcIp: "192.168.10.47",
            dstIp: "192.168.10.5",
            protocol: "SSH",
            summary: "Connection closed by authenticating user root [preauth]",
            flagged: true,
          },
          {
            source: "SPAN (eth0)",
            srcIp: "192.168.10.15",
            dstIp: "52.96.165.130",
            protocol: "TLSv1.3",
            summary: "ClientHello SNI outlook.office365.com (512B)",
          },
        ];
        const pick = samples[Math.floor(Math.random() * samples.length)];

        setLiveLogs((prev) => [
          {
            id: `LOG-${Date.now().toString().slice(-4)}`,
            timestamp: now,
            ...pick,
          },
          ...prev.slice(0, 24),
        ]);
      },
      Math.max(1, config.pollingSeconds) * 1000
    );

    return () => clearInterval(interval);
  }, [streamLive, config.pollingSeconds]);

  const filteredRecords = useMemo(() => {
    return alerts.filter((item) => {
      if (priorityFilter !== "All" && item.priority !== priorityFilter) return false;
      if (onlyUnacknowledged && item.acknowledged) return false;
      if (searchQuery.trim() !== "") {
        const q = searchQuery.toLowerCase();
        const matches =
          item.sourceIp.toLowerCase().includes(q) ||
          item.destinationIp.toLowerCase().includes(q) ||
          item.eventType.toLowerCase().includes(q) ||
          item.mitreId.toLowerCase().includes(q) ||
          item.primary_key.toLowerCase().includes(q);
        if (!matches) return false;
      }
      return true;
    });
  }, [alerts, priorityFilter, onlyUnacknowledged, searchQuery]);

  const acknowledgeAlert = (pk: string) => {
    // Wire to FastAPI: fetch(`/api/alerts/${pk}/ack`, { method: "POST" })
    setAlerts((prev) => prev.map((a) => (a.primary_key === pk ? { ...a, acknowledged: true } : a)));
    if (selectedAlert?.primary_key === pk) {
      setSelectedAlert({ ...selectedAlert, acknowledged: true });
    }
    if (instructionAlert?.primary_key === pk) {
      setInstructionAlert({ ...instructionAlert, acknowledged: true });
    }
  };

  const exportRecords = (format: "json" | "csv") => {
    if (filteredRecords.length === 0) return;
    let content = "";
    let mimeType = "application/json";

    if (format === "json") {
      content = JSON.stringify(filteredRecords, null, 2);
    } else {
      mimeType = "text/csv";
      const headers = [
        "primary_key",
        "timestamp",
        "sourceIp",
        "destinationIp",
        "eventType",
        "isolationForestScore",
        "priority",
        "mitreId",
        "acknowledged",
      ];
      const rows = filteredRecords.map((r) =>
        [
          r.primary_key,
          `"${r.timestamp}"`,
          r.sourceIp,
          r.destinationIp,
          `"${r.eventType.replace(/"/g, '""')}"`,
          r.isolationForestScore,
          r.priority,
          r.mitreId,
          r.acknowledged,
        ].join(",")
      );
      content = [headers.join(","), ...rows].join("\n");
    }

    const blob = new Blob([content], { type: mimeType });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `sentinel_sqlite_export.${format}`;
    link.click();
    URL.revokeObjectURL(url);
  };

  const handleSaveSettings = () => {
    // Wire to FastAPI: fetch("/api/settings", { method: "POST", body: JSON.stringify(config) })
    setSaved(true);
    setTimeout(() => setSaved(false), 2000);
  };

  const handleManualRetrain = async () => {
    setRetraining(true);
    setRetrainSuccess(false);
    try {
      // Wire to FastAPI: await fetch("/api/model/retrain", { method: "POST" });
      await new Promise((resolve) => setTimeout(resolve, 1000));
      setRetrainSuccess(true);
      setTimeout(() => setRetrainSuccess(false), 3000);
    } finally {
      setRetraining(false);
    }
  };

  const priorityBadgeClass = (priority: Priority) => {
    switch (priority) {
      case "High":
        return "bg-red-100 text-red-700 border-red-200 hover:bg-red-100";
      case "Medium":
        return "bg-amber-100 text-amber-800 border-amber-200 hover:bg-amber-100";
      case "Low":
        return "bg-sky-100 text-sky-700 border-sky-200 hover:bg-sky-100";
    }
  };

  const unacknowledgedAlerts = alerts.filter((a) => !a.acknowledged);
  const activeTactics = new Set(alerts.map((a) => a.mitreTactic));

  return (
    <div className="min-h-screen space-y-6 bg-sky-50 p-6 text-slate-900">
      <div className="mx-auto max-w-7xl space-y-6">
        {/* ================= OVERVIEW DASHBOARD HEADER ================= */}
        <div className="flex flex-col gap-4 border-b border-sky-200 pb-4 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <h1 className="flex items-center gap-2 text-2xl font-bold tracking-tight text-slate-900">
              <ShieldAlert className="h-6 w-6 text-sky-600" />
              Sentinel Overview Dashboard
            </h1>
            <p className="text-sm text-slate-500">
              Passive SPAN Monitor · Hybrid Rules + Isolation Forest · SQLite Store
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2 self-start sm:self-auto">
            <Button
              variant="outline"
              onClick={() => setShowMitreMatrix((prev) => !prev)}
              className="border-sky-300 bg-white text-sky-700 hover:bg-sky-100"
            >
              <BookOpen className="mr-2 h-4 w-4" />
              {showMitreMatrix ? "Hide MITRE ATT&CK Matrix" : "MITRE ATT&CK Framework"}
            </Button>

            <Button
              onClick={() => setShowSettings((prev) => !prev)}
              className="bg-sky-600 text-white hover:bg-sky-700"
            >
              <Settings className="mr-2 h-4 w-4" />
              {showSettings ? "Close Settings" : "Open Settings"}
            </Button>
          </div>
        </div>

        {/* ================= COLLAPSIBLE SETTINGS SECTION ================= */}
        {showSettings && (
          <Card className="border-sky-200 bg-white shadow-sm">
            <CardHeader className="border-b border-sky-100 pb-4">
              <CardTitle className="text-lg text-slate-900">
                Sentinel System Configuration
              </CardTitle>
              <CardDescription className="text-slate-500">
                Adjust Isolation Forest sensitivity, MITRE ATT&amp;CK enrichment, and SQLite
                retention.
              </CardDescription>
            </CardHeader>

            <CardContent className="pt-6">
              <Tabs defaultValue="model" className="w-full">
                <TabsList className="grid w-full grid-cols-3 bg-sky-100/80 text-slate-700">
                  <TabsTrigger
                    value="model"
                    className="data-[state=active]:bg-white data-[state=active]:text-sky-700"
                  >
                    <Sliders className="mr-2 h-4 w-4" />
                    Model Config
                  </TabsTrigger>
                  <TabsTrigger
                    value="mitre"
                    className="data-[state=active]:bg-white data-[state=active]:text-sky-700"
                  >
                    <Shield className="mr-2 h-4 w-4" />
                    MITRE ATT&amp;CK Context
                  </TabsTrigger>
                  <TabsTrigger
                    value="storage"
                    className="data-[state=active]:bg-white data-[state=active]:text-sky-700"
                  >
                    <Database className="mr-2 h-4 w-4" />
                    SQLite &amp; Retention
                  </TabsTrigger>
                </TabsList>

                <TabsContent value="model" className="space-y-4 pt-4">
                  <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
                    <div className="space-y-2">
                      <Label htmlFor="threshold">Isolation Forest Threshold (-1.0 to 0.0)</Label>
                      <Input
                        id="threshold"
                        type="number"
                        step="0.05"
                        min="-1"
                        max="0"
                        value={config.anomalyThreshold}
                        onChange={(e) =>
                          setConfig({ ...config, anomalyThreshold: parseFloat(e.target.value) })
                        }
                        className="border-sky-200"
                      />
                      <p className="text-xs text-slate-500">
                        Lower values reduce false positives (target &le; 5%).
                      </p>
                    </div>

                    <div className="space-y-2">
                      <Label htmlFor="retrain">Baseline Retrain Interval (Hours)</Label>
                      <Input
                        id="retrain"
                        type="number"
                        min="1"
                        value={config.retrainIntervalHours}
                        onChange={(e) =>
                          setConfig({
                            ...config,
                            retrainIntervalHours: parseInt(e.target.value, 10) || 24,
                          })
                        }
                        className="border-sky-200"
                      />
                    </div>
                  </div>

                  <div className="flex flex-col justify-between gap-3 rounded-lg border border-sky-100 bg-sky-50/50 p-3 sm:flex-row sm:items-center">
                    <div>
                      <Label className="text-sm font-medium">Manual Baseline Retraining</Label>
                      <p className="text-xs text-slate-500">
                        Immediately re-fit the Isolation Forest model on recent clean telemetry in
                        SQLite.
                      </p>
                    </div>
                    <Button
                      type="button"
                      variant="outline"
                      disabled={retraining}
                      onClick={handleManualRetrain}
                      className="shrink-0 border-sky-300 bg-white text-sky-700 hover:bg-sky-100"
                    >
                      <RefreshCw className={`mr-2 h-4 w-4 ${retraining ? "animate-spin" : ""}`} />
                      {retraining
                        ? "Retraining..."
                        : retrainSuccess
                          ? "Model Updated"
                          : "Retrain Now"}
                    </Button>
                  </div>

                  <div className="flex items-center justify-between rounded-lg border border-sky-100 bg-sky-50/50 p-3">
                    <div>
                      <Label className="text-sm font-medium">Hybrid Rule-Based Engine</Label>
                      <p className="text-xs text-slate-500">
                        Combine deterministic signatures alongside Isolation Forest anomaly scores.
                      </p>
                    </div>
                    <Switch
                      checked={config.enableHybridRules}
                      onCheckedChange={(checked) =>
                        setConfig({ ...config, enableHybridRules: checked })
                      }
                    />
                  </div>
                </TabsContent>

                <TabsContent value="mitre" className="space-y-4 pt-4">
                  <div className="space-y-2">
                    <Label htmlFor="iface">Passive Mirror (SPAN) Interface</Label>
                    <Input
                      id="iface"
                      value={config.spanInterface}
                      onChange={(e) => setConfig({ ...config, spanInterface: e.target.value })}
                      className="border-sky-200 font-mono"
                    />
                  </div>

                  <div className="flex items-center justify-between rounded-lg border border-sky-100 bg-sky-50/50 p-3">
                    <div>
                      <Label className="text-sm font-medium">MITRE ATT&amp;CK Auto-Mapping</Label>
                      <p className="text-xs text-slate-500">
                        Attach tactic IDs and evidence context to every generated alert.
                      </p>
                    </div>
                    <Switch
                      checked={config.enableMitreEnrichment}
                      onCheckedChange={(checked) =>
                        setConfig({ ...config, enableMitreEnrichment: checked })
                      }
                    />
                  </div>

                  <div className="flex items-center justify-between rounded-lg border border-sky-100 bg-sky-50/50 p-3">
                    <div>
                      <Label className="text-sm font-medium">
                        SSH Authentication Log Monitoring
                      </Label>
                      <p className="text-xs text-slate-500">
                        Flag brute-force attempts and off-hours SSH logins (T1110).
                      </p>
                    </div>
                    <Switch
                      checked={config.autoMapSshBruteForce}
                      onCheckedChange={(checked) =>
                        setConfig({ ...config, autoMapSshBruteForce: checked })
                      }
                    />
                  </div>
                </TabsContent>

                <TabsContent value="storage" className="space-y-4 pt-4">
                  <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
                    <div className="space-y-2">
                      <Label htmlFor="retention">Log Retention Window (Days)</Label>
                      <Input
                        id="retention"
                        type="number"
                        min="1"
                        value={config.retentionDays}
                        onChange={(e) =>
                          setConfig({
                            ...config,
                            retentionDays: parseInt(e.target.value, 10) || 30,
                          })
                        }
                        className="border-sky-200"
                      />
                    </div>

                    <div className="space-y-2">
                      <Label htmlFor="poll">Dashboard Feed Refresh (Seconds)</Label>
                      <Input
                        id="poll"
                        type="number"
                        min="1"
                        value={config.pollingSeconds}
                        onChange={(e) =>
                          setConfig({
                            ...config,
                            pollingSeconds: parseInt(e.target.value, 10) || 5,
                          })
                        }
                        className="border-sky-200"
                      />
                    </div>
                  </div>
                </TabsContent>
              </Tabs>

              <div className="mt-6 flex justify-end border-t border-sky-100 pt-4">
                <Button
                  onClick={handleSaveSettings}
                  className="bg-sky-600 text-white hover:bg-sky-700"
                >
                  {saved ? (
                    <>
                      <Check className="mr-2 h-4 w-4" /> Saved
                    </>
                  ) : (
                    <>
                      <Save className="mr-2 h-4 w-4" /> Save Configuration
                    </>
                  )}
                </Button>
              </div>
            </CardContent>
          </Card>
        )}

        {/* ================= ENTIRE MITRE ATT&CK ENTERPRISE FRAMEWORK ================= */}
        {showMitreMatrix && (
          <Card className="border-sky-200 bg-white shadow-sm">
            <CardHeader className="border-b border-sky-100 pb-4">
              <div className="flex flex-col justify-between gap-2 sm:flex-row sm:items-center">
                <div>
                  <CardTitle className="flex items-center gap-2 text-lg text-slate-900">
                    <Shield className="h-5 w-5 text-sky-600" />
                    MITRE ATT&amp;CK Enterprise Framework (All 14 Tactics)
                  </CardTitle>
                  <CardDescription className="text-slate-500">
                    Full kill-chain reference matrix — tactics currently triggered by Sentinel
                    detections are highlighted.
                  </CardDescription>
                </div>
                <Badge
                  variant="outline"
                  className="self-start border-sky-300 bg-sky-50 text-sky-700 sm:self-auto"
                >
                  {activeTactics.size} / 14 Tactics Observed
                </Badge>
              </div>
            </CardHeader>

            <CardContent className="pt-5">
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4 xl:grid-cols-7">
                {MITRE_ENTERPRISE_MATRIX.map((tactic) => {
                  const isTriggered = activeTactics.has(tactic.name);
                  return (
                    <div
                      key={tactic.id}
                      className={`flex flex-col justify-between space-y-2.5 rounded-lg border p-3 ${
                        isTriggered ? "border-red-300 bg-red-50/40" : "border-sky-100 bg-sky-50/40"
                      }`}
                    >
                      <div className="space-y-1">
                        <div className="flex items-center justify-between gap-1">
                          <span className="font-mono text-[11px] font-semibold text-sky-700">
                            {tactic.id}
                          </span>
                          {isTriggered && (
                            <Badge className="border-red-200 bg-red-100 px-1.5 py-0 text-[10px] text-red-700 hover:bg-red-100">
                              Detected
                            </Badge>
                          )}
                        </div>
                        <h3 className="text-xs leading-snug font-bold text-slate-900">
                          {tactic.name}
                        </h3>
                        <p className="text-[11px] leading-tight text-slate-500">
                          {tactic.description}
                        </p>
                      </div>

                      <div className="space-y-1 border-t border-sky-200/60 pt-2">
                        {tactic.keyTechniques.map((tech) => (
                          <div
                            key={tech}
                            className="rounded border border-sky-100 bg-white px-2 py-1 font-mono text-[10px] leading-tight text-slate-700"
                          >
                            {tech}
                          </div>
                        ))}
                      </div>
                    </div>
                  );
                })}
              </div>
            </CardContent>
          </Card>
        )}

        {/* ================= TOP ROW: ALERT FEED WINDOW & TELEMETRY VISUALIZATION ================= */}
        <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
          {/* Node: Alert Feed Window */}
          <Card className="flex flex-col border-sky-200 bg-white shadow-sm">
            <CardHeader className="border-b border-sky-100 pb-3">
              <div className="flex items-center justify-between">
                <div>
                  <CardTitle className="flex items-center gap-2 text-lg text-slate-900">
                    <ShieldAlert className="h-5 w-5 text-red-600" />
                    Alert Feed Window
                  </CardTitle>
                </div>
              </div>
            </CardHeader>

            <CardContent className="flex-1 space-y-3 pt-4">
              {unacknowledgedAlerts.length === 0 ? (
                <div className="rounded-lg border border-sky-100 bg-sky-50/50 p-6 text-center text-sm text-slate-500">
                  All active alerts have been acknowledged.
                </div>
              ) : (
                unacknowledgedAlerts.map((alert) => (
                  <div
                    key={alert.primary_key}
                    onClick={() => setSelectedAlert(alert)}
                    className="flex cursor-pointer flex-col justify-between gap-3 rounded-lg border border-sky-100 bg-sky-50/40 p-3.5 transition-colors hover:bg-sky-100/60 sm:flex-row sm:items-center"
                  >
                    <div className="space-y-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <Badge className={priorityBadgeClass(alert.priority)}>
                          {alert.priority}
                        </Badge>
                        <span className="text-sm font-semibold text-slate-900">
                          {alert.eventType}
                        </span>
                        {config.enableMitreEnrichment && (
                          <Badge
                            variant="outline"
                            className="border-sky-300 bg-white font-mono text-xs text-sky-700"
                          >
                            {alert.mitreId}
                          </Badge>
                        )}
                      </div>
                      <p className="font-mono text-xs text-slate-500">
                        {alert.timestamp} · {alert.sourceIp} &rarr; {alert.destinationIp} · Score:{" "}
                        <span className="font-semibold text-slate-700">
                          {alert.isolationForestScore.toFixed(2)}
                        </span>
                      </p>
                    </div>

                    <div className="flex shrink-0 items-center gap-2">
                      <Button
                        size="sm"
                        variant="outline"
                        onClick={(e) => {
                          e.stopPropagation();
                          setInstructionAlert(alert);
                        }}
                        className="border-sky-200 bg-sky-50 text-sky-800 hover:bg-sky-100"
                      >
                        <ListChecks className="mr-1.5 h-3.5 w-3.5" />
                        Instructions
                      </Button>

                      <Button
                        size="sm"
                        variant="outline"
                        onClick={(e) => {
                          e.stopPropagation();
                          acknowledgeAlert(alert.primary_key);
                        }}
                        className="border-sky-300 bg-white text-sky-700 hover:bg-sky-600 hover:text-white"
                      >
                        Acknowledge
                      </Button>
                    </div>
                  </div>
                ))
              )}
            </CardContent>
          </Card>

          {/* Node: Telemetry / Log Visualization (Tabbed: Live Log Stream vs. Throughput Windows) */}
          <Card className="flex flex-col border-sky-200 bg-white shadow-sm">
            <Tabs defaultValue="live" className="flex flex-1 flex-col">
              <CardHeader className="space-y-3 border-b border-sky-100 pb-3">
                <div className="flex items-center justify-between gap-2">
                  <div>
                    <CardTitle className="flex items-center gap-2 text-lg text-slate-900">
                      <Activity className="h-5 w-5 text-sky-600" />
                      Telemetry / Log Visualization
                    </CardTitle>
                    <CardDescription className="text-slate-500">
                      Switch between incoming SPAN / SSH logs and 10-minute throughput windows
                    </CardDescription>
                  </div>
                  <Badge
                    variant="outline"
                    className="shrink-0 border-sky-300 bg-sky-50 text-sky-700"
                  >
                    1.4s Avg Latency
                  </Badge>
                </div>

                <div className="flex flex-wrap items-center justify-between gap-2">
                  <TabsList className="h-8 bg-sky-100/80 text-slate-700">
                    <TabsTrigger
                      value="live"
                      className="px-3 text-xs data-[state=active]:bg-white data-[state=active]:text-sky-700"
                    >
                      Live Log Stream
                    </TabsTrigger>
                    <TabsTrigger
                      value="windows"
                      className="px-3 text-xs data-[state=active]:bg-white data-[state=active]:text-sky-700"
                    >
                      Throughput Windows
                    </TabsTrigger>
                  </TabsList>

                  <Button
                    type="button"
                    size="sm"
                    variant="outline"
                    onClick={() => setStreamLive((prev) => !prev)}
                    className="h-8 border-sky-200 bg-white px-2.5 text-xs text-slate-700 hover:bg-sky-50"
                  >
                    <span
                      className={`mr-2 h-2 w-2 rounded-full ${
                        streamLive ? "animate-pulse bg-emerald-500" : "bg-slate-400"
                      }`}
                    />
                    {streamLive ? `Streaming (${config.pollingSeconds}s)` : "Paused"}
                  </Button>
                </div>
              </CardHeader>

              {/* Tab 1: Incoming Live Logs */}
              <TabsContent value="live" className="m-0 flex-1">
                <CardContent className="max-h-80 overflow-y-auto pt-2">
                  <Table>
                    <TableHeader>
                      <TableRow className="border-sky-100 hover:bg-transparent">
                        <TableHead className="text-slate-600">Time</TableHead>
                        <TableHead className="text-slate-600">Source</TableHead>
                        <TableHead className="text-slate-600">Flow (Src &rarr; Dst)</TableHead>
                        <TableHead className="text-slate-600">Proto</TableHead>
                        <TableHead className="text-slate-600">Log Event</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {liveLogs.map((log) => (
                        <TableRow
                          key={log.id}
                          className={
                            log.flagged
                              ? "border-sky-100 bg-red-50/40 hover:bg-red-50/70"
                              : "border-sky-100 hover:bg-sky-50/80"
                          }
                        >
                          <TableCell className="font-mono text-xs whitespace-nowrap text-slate-600">
                            {log.timestamp}
                          </TableCell>
                          <TableCell className="whitespace-nowrap">
                            <Badge
                              variant="outline"
                              className="border-sky-200 bg-sky-50 font-mono text-[11px] text-sky-700"
                            >
                              {log.source}
                            </Badge>
                          </TableCell>
                          <TableCell className="font-mono text-xs whitespace-nowrap text-slate-800">
                            {log.srcIp} &rarr; {log.dstIp}
                          </TableCell>
                          <TableCell className="font-mono text-xs font-semibold text-slate-700">
                            {log.protocol}
                          </TableCell>
                          <TableCell className="font-mono text-xs text-slate-700">
                            {log.summary}
                          </TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                </CardContent>
              </TabsContent>

              {/* Tab 2: 10-Minute Window Summary */}
              <TabsContent value="windows" className="m-0 flex-1">
                <CardContent className="pt-2">
                  <Table>
                    <TableHeader>
                      <TableRow className="border-sky-100 hover:bg-transparent">
                        <TableHead className="text-slate-600">Window</TableHead>
                        <TableHead className="text-slate-600">Throughput</TableHead>
                        <TableHead className="text-slate-600">Top Protocol</TableHead>
                        <TableHead className="text-slate-600">Peak Intensity</TableHead>
                        <TableHead className="text-right text-slate-600">Status</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {TELEMETRY_WINDOWS.map((bucket) => (
                        <TableRow
                          key={bucket.window}
                          className={
                            bucket.isSpike
                              ? "border-sky-100 bg-red-50/40 hover:bg-red-50/70"
                              : "border-sky-100 hover:bg-sky-50/80"
                          }
                        >
                          <TableCell className="font-mono text-xs font-medium text-slate-700">
                            {bucket.window}
                          </TableCell>
                          <TableCell className="font-mono text-xs text-slate-800">
                            {bucket.packetsPerSec.toLocaleString()} pkt/s
                          </TableCell>
                          <TableCell className="font-mono text-xs text-slate-600">
                            {bucket.topProtocol}
                          </TableCell>
                          <TableCell className="font-mono text-xs font-semibold text-slate-700">
                            {bucket.anomalyPeak}%
                          </TableCell>
                          <TableCell className="text-right">
                            {bucket.isSpike ? (
                              <Badge className="border-red-200 bg-red-100 text-red-700 hover:bg-red-100">
                                Spike
                              </Badge>
                            ) : (
                              <Badge
                                variant="outline"
                                className="border-sky-200 bg-sky-50 text-sky-700"
                              >
                                Baseline
                              </Badge>
                            )}
                          </TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                </CardContent>
              </TabsContent>
            </Tabs>
          </Card>
        </div>

        {/* ================= BOTTOM ROW: SQLITE VISUALIZATION + FILTERING + EXPORT ================= */}
        <Card className="border-sky-200 bg-white shadow-sm">
          <CardHeader className="border-b border-sky-100 pb-4">
            <div className="flex flex-col justify-between gap-4 md:flex-row md:items-center">
              <div>
                <CardTitle className="flex items-center gap-2 text-lg text-slate-900">
                  <Database className="h-5 w-5 text-sky-600" />
                  SQLite Telemetry &amp; Alert Visualization
                </CardTitle>
                <CardDescription className="text-slate-500">
                  Query normalized SQLite records (Timestamp, IPs, Event Type, Score), filter
                  results, and export.
                </CardDescription>
              </div>

              {/* Node: Export via JSON or CSV */}
              <div className="flex items-center gap-2">
                <Button
                  size="sm"
                  variant="outline"
                  onClick={() => exportRecords("json")}
                  className="border-sky-300 bg-white text-sky-700 hover:bg-sky-50"
                >
                  <Download className="mr-1.5 h-4 w-4" />
                  Export JSON
                </Button>
                <Button
                  size="sm"
                  variant="outline"
                  onClick={() => exportRecords("csv")}
                  className="border-sky-300 bg-white text-sky-700 hover:bg-sky-50"
                >
                  <Download className="mr-1.5 h-4 w-4" />
                  Export CSV
                </Button>
              </div>
            </div>

            {/* Node: Filtering Capabilities */}
            <div className="mt-4 flex flex-col items-stretch justify-between gap-3 rounded-lg border border-sky-100 bg-sky-50/60 p-3 md:flex-row md:items-center">
              <div className="relative max-w-md flex-1">
                <Search className="absolute top-1/2 left-3 h-4 w-4 -translate-y-1/2 text-slate-400" />
                <Input
                  placeholder="Filter by IP, Event Type, or MITRE ID..."
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  className="h-9 border-sky-200 bg-white pl-9"
                />
              </div>

              <div className="flex flex-wrap items-center gap-2">
                <span className="mr-1 flex items-center gap-1 text-xs font-medium text-slate-500">
                  <Filter className="h-3.5 w-3.5" /> Priority:
                </span>
                {(["All", "High", "Medium", "Low"] as const).map((level) => (
                  <Button
                    key={level}
                    size="sm"
                    variant={priorityFilter === level ? "default" : "outline"}
                    onClick={() => setPriorityFilter(level)}
                    className={
                      priorityFilter === level
                        ? "h-8 bg-sky-600 px-3 text-xs text-white hover:bg-sky-700"
                        : "h-8 border-sky-200 bg-white px-3 text-xs text-slate-700 hover:bg-sky-100"
                    }
                  >
                    {level}
                  </Button>
                ))}

                <div className="ml-2 flex items-center gap-2 border-l border-sky-200 pl-2">
                  <Switch
                    id="unack-only"
                    checked={onlyUnacknowledged}
                    onCheckedChange={setOnlyUnacknowledged}
                  />
                  <Label htmlFor="unack-only" className="cursor-pointer text-xs text-slate-600">
                    Unacknowledged only
                  </Label>
                </div>
              </div>
            </div>
          </CardHeader>

          <CardContent className="pt-2">
            <Table>
              <TableHeader>
                <TableRow className="border-sky-100 hover:bg-transparent">
                  <TableHead className="text-slate-600">Timestamp</TableHead>
                  <TableHead className="text-slate-600">Source IP &rarr; Dest IP</TableHead>
                  <TableHead className="text-slate-600">Event Type</TableHead>
                  <TableHead className="text-slate-600">MITRE Context</TableHead>
                  <TableHead className="text-slate-600">Score</TableHead>
                  <TableHead className="text-slate-600">Priority</TableHead>
                  <TableHead className="text-right text-slate-600">Acknowledgement</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {filteredRecords.length === 0 ? (
                  <TableRow>
                    <TableCell colSpan={7} className="py-8 text-center text-sm text-slate-500">
                      No SQLite records match the current filter criteria.
                    </TableCell>
                  </TableRow>
                ) : (
                  filteredRecords.map((row) => (
                    <TableRow
                      key={row.primary_key}
                      onClick={() => setSelectedAlert(row)}
                      className="cursor-pointer border-sky-100 hover:bg-sky-50/80"
                    >
                      <TableCell className="font-mono text-xs whitespace-nowrap text-slate-600">
                        {row.timestamp}
                      </TableCell>
                      <TableCell className="font-mono text-xs whitespace-nowrap text-slate-800">
                        {row.sourceIp} &rarr; {row.destinationIp}
                      </TableCell>
                      <TableCell className="text-sm font-medium text-slate-900">
                        {row.eventType}
                      </TableCell>
                      <TableCell>
                        {config.enableMitreEnrichment ? (
                          <Badge
                            variant="outline"
                            className="border-sky-200 bg-sky-50 font-mono text-xs text-sky-700"
                          >
                            {row.mitreId} · {row.mitreTactic}
                          </Badge>
                        ) : (
                          <span className="text-xs text-slate-400">Disabled</span>
                        )}
                      </TableCell>
                      <TableCell className="font-mono text-xs font-semibold text-slate-700">
                        {row.isolationForestScore.toFixed(2)}
                      </TableCell>
                      <TableCell>
                        <Badge className={priorityBadgeClass(row.priority)}>{row.priority}</Badge>
                      </TableCell>
                      <TableCell className="text-right">
                        {row.acknowledged ? (
                          <span className="inline-flex items-center text-xs font-medium text-emerald-600">
                            <CheckCircle2 className="mr-1 h-4 w-4" /> Acknowledged
                          </span>
                        ) : (
                          <Button
                            size="sm"
                            variant="outline"
                            onClick={(e) => {
                              e.stopPropagation();
                              acknowledgeAlert(row.primary_key);
                            }}
                            className="h-7 border-sky-300 bg-white px-2.5 text-xs text-sky-700 hover:bg-sky-600 hover:text-white"
                          >
                            Acknowledge
                          </Button>
                        )}
                      </TableCell>
                    </TableRow>
                  ))
                )}
              </TableBody>
            </Table>
          </CardContent>
        </Card>
      </div>

      {/* ================= SLIDE-OVER TRIAGE INSTRUCTIONS DRAWER ================= */}
      <Sheet open={!!instructionAlert} onOpenChange={() => setInstructionAlert(null)}>
        <SheetContent className="border-sky-200 bg-white text-slate-900 sm:max-w-lg">
          {instructionAlert && (
            <>
              <SheetHeader>
                <SheetTitle className="flex items-center gap-2 text-slate-900">
                  <ListChecks className="h-5 w-5 text-sky-600" />
                  Triage Playbook: {instructionAlert.primary_key}
                </SheetTitle>
                <SheetDescription className="text-slate-500">
                  Recommended response steps for {instructionAlert.eventType} (
                  {instructionAlert.mitreId})
                </SheetDescription>
              </SheetHeader>

              <div className="mt-6 space-y-4">
                <div className="flex flex-wrap gap-2">
                  <Badge className={priorityBadgeClass(instructionAlert.priority)}>
                    {instructionAlert.priority} Priority
                  </Badge>
                  <Badge
                    variant="outline"
                    className="border-sky-300 bg-sky-50 font-mono text-sky-700"
                  >
                    {instructionAlert.mitreId} · {instructionAlert.mitreTactic}
                  </Badge>
                </div>

                <div className="space-y-3 rounded-lg border border-sky-200 bg-sky-50/70 p-4">
                  <h4 className="text-xs font-semibold tracking-wider text-slate-500 uppercase">
                    Actionable Analyst Steps
                  </h4>
                  <ol className="list-inside list-decimal space-y-2.5 text-sm text-slate-800">
                    {instructionAlert.remediationSteps.map((step, index) => (
                      <li key={index} className="leading-relaxed">
                        {step}
                      </li>
                    ))}
                  </ol>
                </div>

                {!instructionAlert.acknowledged && (
                  <Button
                    className="w-full bg-sky-600 text-white hover:bg-sky-700"
                    onClick={() => acknowledgeAlert(instructionAlert.primary_key)}
                  >
                    Complete &amp; Acknowledge Alert
                  </Button>
                )}
              </div>
            </>
          )}
        </SheetContent>
      </Sheet>

      {/* ================= SLIDE-OVER EVIDENCE & MITRE DRAWER ================= */}
      <Sheet open={!!selectedAlert} onOpenChange={() => setSelectedAlert(null)}>
        <SheetContent className="border-sky-200 bg-white text-slate-900 sm:max-w-lg">
          {selectedAlert && (
            <>
              <SheetHeader>
                <SheetTitle className="flex items-center gap-2 text-slate-900">
                  <Terminal className="h-5 w-5 text-sky-600" />
                  {selectedAlert.primary_key}: {selectedAlert.eventType}
                </SheetTitle>
                <SheetDescription className="text-slate-500">
                  {selectedAlert.sourceIp} &rarr; {selectedAlert.destinationIp} at{" "}
                  {selectedAlert.timestamp}
                </SheetDescription>
              </SheetHeader>

              <div className="mt-6 space-y-4">
                <div className="flex flex-wrap gap-2">
                  <Badge className={priorityBadgeClass(selectedAlert.priority)}>
                    {selectedAlert.priority} Priority
                  </Badge>
                  <Badge
                    variant="outline"
                    className="border-sky-300 bg-sky-50 font-mono text-sky-700"
                  >
                    {selectedAlert.mitreId} ({selectedAlert.mitreTactic})
                  </Badge>
                  <Badge variant="outline" className="border-slate-200 font-mono text-slate-700">
                    IF Score: {selectedAlert.isolationForestScore.toFixed(2)}
                  </Badge>
                </div>

                <div className="rounded-lg border border-sky-200 bg-sky-50/70 p-4">
                  <h4 className="mb-2 text-xs font-semibold tracking-wider text-slate-500 uppercase">
                    Supporting Packet &amp; Log Evidence
                  </h4>
                  <p className="font-mono text-xs leading-relaxed text-slate-800">
                    {selectedAlert.evidence}
                  </p>
                </div>

                {!selectedAlert.acknowledged && (
                  <Button
                    className="w-full bg-sky-600 text-white hover:bg-sky-700"
                    onClick={() => acknowledgeAlert(selectedAlert.primary_key)}
                  >
                    Acknowledge Alert
                  </Button>
                )}
              </div>
            </>
          )}
        </SheetContent>
      </Sheet>
    </div>
  );
}
