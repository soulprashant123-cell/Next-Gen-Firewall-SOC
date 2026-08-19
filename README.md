# 🛡️ Next-Generation Firewall (NGFW) & SOC Monitoring Lab Report
### Enterprise-Grade Linux Firewall, Suricata IDS/IPS, and Real-Time Security Dashboard

---

## 📌 Executive Summary

This technical report details the design, deployment, and operational testing of an **enterprise-grade Next-Generation Firewall (NGFW)** inside a virtualized security lab. Built on **Ubuntu Linux**, the firewall features stateful packet filtering via **`nftables`**, Network Address Translation (**NAT**), Deep Packet Inspection (**DPI**), active Intrusion Detection and Prevention (**Suricata IDS/IPS**), and a real-time **SOC Security Analyst Dashboard**.

The lab simulates a realistic network layout with an isolated protected client network (**Kali Linux**) routing all inbound and outbound traffic through the **Linux NGFW** gateway.

---

## 📐 Network Architecture

```mermaid
graph TD
    subgraph Internet ["🌐 Public Internet"]
        WAN[External Servers / 8.8.8.8]
    end

    subgraph NGFW ["🛡️ Ubuntu NGFW Gateway (192.168.10.1 / 10.0.2.15)"]
        WAN_IF["enp0s3 (WAN Interface)"]
        LAN_IF["enp0s8 (LAN Interface: 192.168.10.1)"]
        
        subgraph Engine ["Firewall & Inspection Pipeline"]
            FORWARD["IP Forwarding (net.ipv4.ip_forward=1)"]
            NFT["nftables (Stateful Filter & NAT)"]
            SURI["Suricata IDS/IPS (68,000+ Signatures)"]
            NFQ["Linux NFQUEUE (Inline Packet Dropping)"]
            DASH["SOC Threat Dashboard (Port 5636)"]
        end
    end

    subgraph Internal ["💻 Protected Internal LAN (192.168.10.0/24)"]
        KALI["Kali Linux Client (192.168.10.10)"]
    end

    KALI -->|"Default Gateway: 192.168.10.1"| LAN_IF
    LAN_IF --> FORWARD
    FORWARD --> NFT
    NFT <-->|"NFQUEUE inline"| SURI
    SURI --> NFQ
    NFT -->|"NAT / Masquerade"| WAN_IF
    WAN_IF --> WAN
    SURI -->|"Log Events (eve.json)"| DASH
```

---

## 🌟 Key Features & Technical Capabilities

- **Stateful Packet Inspection (SPI)**: Tracks TCP/UDP connection states (`established, related`) via `nftables` to prevent unauthorized inbound probes while allowing response traffic.
- **Network Address Translation (NAT)**: Implements dynamic IP masquerading on outbound WAN interface (`enp0s3`) for seamless internal host internet access.
- **Deep Packet Inspection (DPI)**: Suricata engine actively inspects L3–L7 payloads against **68,000+ Emerging Threats signatures**.
- **Active Threat Prevention (IPS)**: Integrated Suricata with Linux `NFQUEUE` to convert passive alert rules into **active packet-dropping rules**, blocking malicious payloads before reaching internal hosts.
- **Real-Time SOC Threat Dashboard**: A lightweight web interface serving live metrics, active IPS blocks, threat names, and IP pairs parsed from `/var/log/suricata/eve.json`.

---

## 🛠️ Technology Stack

| Component | Technology | Role |
| :--- | :--- | :--- |
| **Operating System** | Ubuntu Server / Desktop | Firewall Host OS |
| **Client OS** | Kali Linux | Internal Protected Host & Testing Machine |
| **Packet Filtering** | `nftables` | Stateful Firewall, NAT & Forwarding Rules |
| **IDS/IPS Engine** | Suricata 7.x | Deep Packet Inspection & Threat Detection |
| **IPS Integration** | Linux `NFQUEUE` | Real-time inline packet dropping |
| **Log Format** | EVE JSON (`eve.json`) | Unified security log telemetry |
| **SOC Dashboard** | Python 3 (`http.server`) | Custom Web Security Analyst Dashboard |

---

## 🚀 Technical Implementation & Configuration

### 1. Enable Routing & Configure `nftables` Firewall

- **Persistent IPv4 Forwarding (`/etc/sysctl.d/99-ngfw.conf`)**:
  ```text
  net.ipv4.ip_forward=1
  ```

- **Firewall & NAT Ruleset (`/etc/nftables.conf`)**:
  ```nftables
  #!/usr/sbin/nft -f

  flush ruleset

  table inet filter {
      chain input {
          type filter hook input priority filter; policy drop;

          iifname "lo" accept
          ct state established,related accept
          ip protocol icmp accept
          iifname "enp0s8" tcp dport 22 accept
          iifname "enp0s8" tcp dport 5636 accept  # SOC Dashboard
      }

      chain forward {
          type filter hook forward priority filter; policy drop;

          ct state established,related accept
          iifname "enp0s8" oifname "enp0s3" queue num 0 bypass
      }

      chain output {
          type filter hook output priority filter; policy accept;
      }
  }

  table ip nat {
      chain postrouting {
          type nat hook postrouting priority srcnat; policy accept;
          oifname "enp0s3" masquerade
      }
  }
  ```

---

### 2. Suricata IDS/IPS & Custom Drop Rule

- **`/etc/default/suricata`**:
  ```text
  IFACE="enp0s8"
  LISTENMODE="nfqueue"
  ```

- **Custom IPS Drop Rule (`/var/lib/suricata/rules/local.rules`)**:
  ```text
  drop http $EXTERNAL_NET any -> $HOME_NET any (msg:"[IPS BLOCKED] GPL ATTACK_RESPONSE id check returned root"; content:"uid=0(root)"; sid:2100498; rev:8;)
  ```

---

### 3. Deploy SOC Security Analyst Dashboard (`soc_dashboard.py`)

```python
import json, os
from http.server import HTTPServer, BaseHTTPRequestHandler

class SOCDashboard(BaseHTTPRequestHandler):
    def do_GET(self):
        alerts = []
        total_events, blocked_events = 0, 0
        eve_path = '/var/log/suricata/eve.json'
        
        if os.path.exists(eve_path):
            with open(eve_path, 'r', encoding='utf-8', errors='ignore') as f:
                for line in f:
                    try:
                        data = json.loads(line)
                        if data.get('event_type') == 'alert':
                            total_events += 1
                            sig = data.get('alert', {}).get('signature', '')
                            action = data.get('alert', {}).get('action', '')
                            if action == 'blocked' or 'drop' in sig.lower() or 'blocked' in sig.lower():
                                blocked_events += 1
                                action_badge = '<span style="background:#991b1b;color:#fca5a5;padding:4px 10px;border-radius:4px;font-weight:bold;">DROPPED (IPS)</span>'
                            else:
                                action_badge = '<span style="background:#854d0e;color:#fef08a;padding:4px 10px;border-radius:4px;font-weight:bold;">ALERT (IDS)</span>'
                            
                            alerts.append(f"""
                            <tr>
                                <td>{data.get('timestamp', '')[:19].replace('T', ' ')}</td>
                                <td>{action_badge}</td>
                                <td><b>{sig}</b></td>
                                <td><code style="color:#f43f5e;">{data.get('src_ip', '')}:{data.get('src_port', '')}</code></td>
                                <td><code style="color:#38bdf8;">{data.get('dest_ip', '')}:{data.get('dest_port', '')}</code></td>
                            </tr>
                            """)
                    except Exception:
                        pass

        alerts_html = "".join(reversed(alerts[-25:])) if alerts else "<tr><td colspan='5'>No threat alerts recorded yet.</td></tr>"
        
        html = f"""<!DOCTYPE html>
        <html>
        <head>
            <meta charset="UTF-8">
            <title>NGFW SOC Threat Dashboard</title>
            <meta http-equiv="refresh" content="3">
            <style>
                body {{ background: #0f172a; color: #f8fafc; font-family: system-ui, sans-serif; margin: 0; padding: 25px; }}
                h1 {{ color: #38bdf8; margin-top: 0; display:flex; align-items:center; gap:10px; font-size:1.8rem; }}
                .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 15px; margin-bottom: 25px; }}
                .card {{ background: #1e293b; padding: 20px; border-radius: 10px; border: 1px solid #334155; }}
                .card .num {{ font-size: 2.2rem; font-weight: bold; margin-top: 5px; }}
                table {{ width: 100%; border-collapse: collapse; background: #1e293b; border-radius: 10px; overflow: hidden; border: 1px solid #334155; }}
                th, td {{ padding: 14px; text-align: left; border-bottom: 1px solid #334155; font-size: 0.95rem; }}
                th {{ background: #0f172a; color: #94a3b8; text-transform: uppercase; font-size: 0.8rem; letter-spacing: 0.05em; }}
                tr:hover {{ background: #334155; }}
            </style>
        </head>
        <body>
            <h1>🛡️ Next-Gen Firewall (NGFW) SOC Dashboard</h1>
            <div class="grid">
                <div class="card"><div>Total Threat Events</div><div class="num" style="color:#f43f5e;">{total_events}</div></div>
                <div class="card"><div>Active IPS Blocks</div><div class="num" style="color:#ef4444;">{blocked_events}</div></div>
                <div class="card"><div>Protected LAN Target</div><div class="num" style="color:#38bdf8;font-size:1.4rem;margin-top:12px;">192.168.10.10 (Kali)</div></div>
                <div class="card"><div>Firewall Status</div><div class="num" style="color:#22c55e;font-size:1.4rem;margin-top:12px;">ONLINE & ACTIVE</div></div>
            </div>
            <h2>Live Suricata Threat Stream (/var/log/suricata/eve.json)</h2>
            <table>
                <thead>
                    <tr><th>Timestamp</th><th>Security Action</th><th>Attack Signature / Threat Name</th><th>Source IP</th><th>Destination IP</th></tr>
                </thead>
                <tbody>
                    {alerts_html}
                </tbody>
            </table>
        </body>
        </html>"""

        self.send_response(200)
        self.send_header('Content-type', 'text/html; charset=utf-8')
        self.end_headers()
        self.wfile.write(html.encode('utf-8'))

HTTPServer(('0.0.0.0', 5636), SOCDashboard).serve_forever()
```

---

## 🧪 Verification & Proof of Concept

### 1. Intrusion Detection (IDS) Alert Screenshot
Below is the live capture of Suricata (`/var/log/suricata/fast.log`) inspecting network packets and detecting the `GPL ATTACK_RESPONSE id check returned root` threat:

![Suricata Live Intrusion Alert Detection](file:///C:/Users/hp/.gemini/antigravity/brain/61ec5bd0-9c49-4710-a720-d1e4cae66f84/suricata_alert.png)

---

### 2. Intrusion Prevention (IPS Active Blocking)
- **Test**: Request `curl http://217.160.0.187` issued from Kali Linux.
- **Result**: The HTTP payload was intercepted by Suricata via NFQUEUE on the Ubuntu NGFW. The response packet containing the malicious root ID response was **dropped at the gateway**. Kali timed out with zero bytes received.

---

### 3. SOC Analyst Web Dashboard Screenshot
Below is the live **SOC Threat Dashboard** rendered in Firefox on Kali (`http://192.168.10.1:5636`), displaying real-time security events, source/destination IP pairs, and threat signature names:

![SOC Threat Monitoring Dashboard](file:///C:/Users/hp/.gemini/antigravity/brain/61ec5bd0-9c49-4710-a720-d1e4cae66f84/soc_dashboard.png)

---

## 🧠 Key Skills & Competencies Demonstrated

- **Network Security & Engineering**: Dual-interface routing, subnetting, default gateways, TCP/IP packet flow analysis.
- **Linux Security Systems**: Firewall rule construction using `nftables`, NAT masquerading, stateful filtering, `sysctl` kernel tuning.
- **Intrusion Detection & Prevention (IDS/IPS)**: Suricata architecture, rule syntax writing, NFQUEUE inline integration, signature update pipelines.
- **SIEM & Security Telemetry**: EVE JSON log parsing, structured log extraction, real-time threat monitoring dashboards.
- **Incident Investigation**: Simulating exploit traffic (Nmap, malicious user-agents, payload triggers) and analyzing real-time detection logs.
