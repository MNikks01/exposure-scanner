export type Severity = "critical" | "high" | "medium" | "low" | "info";
export const SEVERITY_ORDER: Severity[] = ["critical", "high", "medium", "low", "info"];

export interface PortRule {
  port: number;
  service: string;
  severity: Severity;
  /** Why it matters, in words a non-specialist owner understands. */
  why: string;
  fix: string;
}

const db = (service: string, port: number, severity: Severity = "high"): PortRule => ({
  port,
  service,
  severity,
  why: `${service} is a database. Exposed to the internet, it is scanned and brute-forced within hours, and a weak or missing password leaks or ransoms your data.`,
  fix: `Block port ${port} in your firewall or cloud security group; let only your app servers or a VPN reach it.`,
});
const remote = (service: string, port: number): PortRule => ({
  port,
  service,
  severity: "critical",
  why: `${service} gives remote control of a machine. It is the most common way ransomware gets into small businesses.`,
  fix: `Close port ${port} to the internet and reach the machine through a VPN or zero-trust access instead.`,
});

/** The ports checked on every host: services that should rarely face the internet, plus web ports for TLS and redirect checks. */
export const PORTS: PortRule[] = [
  {
    port: 21,
    service: "FTP",
    severity: "high",
    why: "FTP sends usernames, passwords and files unencrypted.",
    fix: "Replace FTP with SFTP, or close port 21.",
  },
  {
    port: 22,
    service: "SSH",
    severity: "medium",
    why: "SSH open to everyone is attacked by password-guessing bots all day.",
    fix: "Allow port 22 only from your office or VPN addresses, and use key-only logins.",
  },
  {
    port: 23,
    service: "Telnet",
    severity: "critical",
    why: "Telnet is unencrypted remote login; anyone on the path can read the password.",
    fix: "Turn Telnet off and close port 23; use SSH over a VPN.",
  },
  {
    port: 25,
    service: "SMTP",
    severity: "low",
    why: "A mail server is expected here, but an open relay lets spammers send as you.",
    fix: "Confirm the mail server needs authentication to relay; close port 25 if you run no mail server.",
  },
  {
    port: 80,
    service: "HTTP",
    severity: "info",
    why: "A website is served without encryption on this port.",
    fix: "Redirect all HTTP traffic to HTTPS.",
  },
  {
    port: 443,
    service: "HTTPS",
    severity: "info",
    why: "A website is served over HTTPS.",
    fix: "Keep the certificate valid and renewed automatically.",
  },
  {
    port: 445,
    service: "Windows file sharing (SMB)",
    severity: "critical",
    why: "SMB exposed to the internet is how WannaCry spread; file shares leak documents.",
    fix: "Close port 445 to the internet; share files through a VPN or a cloud drive.",
  },
  remote("Remote Desktop (RDP)", 3389),
  remote("VNC remote desktop", 5900),
  db("Microsoft SQL Server", 1433),
  db("MySQL", 3306),
  db("PostgreSQL", 5432),
  db("MongoDB", 27017, "critical"),
  db("Redis", 6379, "critical"),
  db("Elasticsearch", 9200, "critical"),
  db("CouchDB", 5984),
  db("Memcached", 11211),
  {
    port: 2375,
    service: "Docker API",
    severity: "critical",
    why: "An open Docker API lets anyone run programs on the server, which is how most cryptominer infections start.",
    fix: "Close port 2375; manage Docker over SSH or with TLS client certificates on 2376.",
  },
  {
    port: 6443,
    service: "Kubernetes API",
    severity: "medium",
    why: "The cluster's control plane is reachable from anywhere; one leaked credential gives full control.",
    fix: "Restrict the API server to known addresses or a private endpoint.",
  },
  {
    port: 10250,
    service: "Kubernetes kubelet",
    severity: "critical",
    why: "An exposed kubelet can let anyone run commands inside your containers.",
    fix: "Close port 10250 to the internet and require kubelet authentication.",
  },
  ...[8000, 8080, 8443, 8888].map((port): PortRule => ({
    port,
    service: "Web admin or development server",
    severity: "medium",
    why: "Alternate web ports usually serve admin panels, staging sites or dev servers, which are rarely hardened.",
    fix: `Check what runs on port ${port}; close it or put it behind a login and an IP allowlist.`,
  })),
];
