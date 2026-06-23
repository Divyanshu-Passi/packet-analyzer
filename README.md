# 🔍 DPI Engine — Deep Packet Inspection System

![C++17](https://img.shields.io/badge/C%2B%2B-17-blue?logo=c%2B%2B)
![Platform](https://img.shields.io/badge/platform-Linux%20%7C%20macOS-lightgrey)
![License](https://img.shields.io/badge/license-MIT-green)
![Architecture](https://img.shields.io/badge/architecture-multi--threaded-orange)

A high-performance **Deep Packet Inspection (DPI)** engine written in C++17 that analyzes network traffic captures (PCAP files), classifies application-layer protocols, extracts TLS SNI fields, and enforces configurable blocking rules — all without any external libraries.

---

## 📖 Table of Contents

1. [What is DPI?](#1-what-is-dpi)
2. [Networking Background](#2-networking-background)
3. [Project Overview](#3-project-overview)
4. [File Structure](#4-file-structure)
5. [The Journey of a Packet — Simple Version](#5-the-journey-of-a-packet--simple-version)
6. [The Journey of a Packet — Multi-threaded Version](#6-the-journey-of-a-packet--multi-threaded-version)
7. [Deep Dive: Each Component](#7-deep-dive-each-component)
8. [How SNI Extraction Works](#8-how-sni-extraction-works)
9. [How Blocking Works](#9-how-blocking-works)
10. [Building and Running](#10-building-and-running)
11. [Understanding the Output](#11-understanding-the-output)
12. [Extending the Project](#12-extending-the-project)

---

## 1. What is DPI?

**Deep Packet Inspection (DPI)** is a technology used to examine the contents of network packets as they pass through a checkpoint. Unlike simple firewalls that only look at packet headers (source/destination IP), DPI looks *inside* the packet payload.

### Real-World Uses

- **ISPs** — Throttle or block certain applications (e.g., BitTorrent)
- **Enterprises** — Block social media on office networks
- **Parental Controls** — Block inappropriate websites
- **Security** — Detect malware or intrusion attempts

### What This DPI Engine Does

```
User Traffic (PCAP) → [DPI Engine] → Filtered Traffic (PCAP)
                           ↓
                    - Identifies apps (YouTube, Facebook, etc.)
                    - Blocks based on rules
                    - Generates reports
```

---

## 2. Networking Background

### The Network Stack (Layers)

When you visit a website, data travels through multiple "layers":

```
┌─────────────────────────────────────────────────────────┐
│ Layer 7: Application    │ HTTP, TLS, DNS               │
├─────────────────────────────────────────────────────────┤
│ Layer 4: Transport      │ TCP (reliable), UDP (fast)   │
├─────────────────────────────────────────────────────────┤
│ Layer 3: Network        │ IP addresses (routing)       │
├─────────────────────────────────────────────────────────┤
│ Layer 2: Data Link      │ MAC addresses (local network)│
└─────────────────────────────────────────────────────────┘
```

### A Packet's Structure

Every network packet is like a **Russian nesting doll** — headers wrapped inside headers:

```
┌──────────────────────────────────────────────────────────────────┐
│ Ethernet Header (14 bytes)                                       │
│ ┌──────────────────────────────────────────────────────────────┐ │
│ │ IP Header (20 bytes)                                         │ │
│ │ ┌──────────────────────────────────────────────────────────┐ │ │
│ │ │ TCP Header (20 bytes)                                    │ │ │
│ │ │ ┌──────────────────────────────────────────────────────┐ │ │ │
│ │ │ │ Payload (Application Data)                           │ │ │ │
│ │ │ │ e.g., TLS Client Hello with SNI                      │ │ │ │
│ │ │ └──────────────────────────────────────────────────────┘ │ │ │
│ │ └──────────────────────────────────────────────────────────┘ │ │
│ └──────────────────────────────────────────────────────────────┘ │
└──────────────────────────────────────────────────────────────────┘
```

### The Five-Tuple

A **connection** (or "flow") is uniquely identified by 5 values:

| Field | Example | Purpose |
|---|---|---|
| Source IP | 192.168.1.100 | Who is sending |
| Destination IP | 172.217.14.206 | Where it's going |
| Source Port | 54321 | Sender's application identifier |
| Destination Port | 443 | Service being accessed (443 = HTTPS) |
| Protocol | TCP (6) | TCP or UDP |

**Why this matters:**
- All packets with the same 5-tuple belong to the same connection
- If we block one packet of a connection, we block all of them
- This is how we "track" conversations between computers

### What is SNI?

**Server Name Indication (SNI)** is part of the TLS/HTTPS handshake. When you visit `https://www.youtube.com`:

1. Your browser sends a "Client Hello" message
2. This message includes the domain name in **plaintext** (not encrypted yet!)
3. The server uses this to know which certificate to send

```
TLS Client Hello:
├── Version: TLS 1.2
├── Random: [32 bytes]
├── Cipher Suites: [list]
└── Extensions:
    └── SNI Extension:
        └── Server Name: "www.youtube.com"  ← We extract THIS
```

**This is the key to DPI**: Even though HTTPS is encrypted, the domain name is visible in the very first packet.

---

## 3. Project Overview

```
┌─────────────┐     ┌─────────────┐     ┌─────────────┐
│  Wireshark  │     │  DPI Engine │     │   Output    │
│  Capture    │ ──► │  - Parse    │ ──► │   PCAP      │
│ (input.pcap)│     │  - Classify │     │  (filtered) │
└─────────────┘     │  - Block    │     └─────────────┘
                    │  - Report   │
                    └─────────────┘
```

### Two Versions

| Version | File | Use Case |
|---|---|---|
| Simple (Single-threaded) | `src/main_working.cpp` | Learning, small captures |
| Multi-threaded | `src/dpi_mt.cpp` | Production, large captures |

---

## 4. File Structure

```
packet_analyzer/
├── include/                   # Header files (declarations)
│   ├── [header files...]      # (Keep your existing include list here)
│
├── src/                       # Implementation files
│   ├── main_working.cpp       # ★ SIMPLE VERSION ★
│   ├── dpi_mt.cpp             # ★ MULTI-THREADED VERSION ★
│   ├── main.cpp               # Standard entry point
│   └── [other .cpp files]     # Supporting implementation files
│
├── CMakeLists.txt             # CMake build configuration
├── generate_test_pcap.py      # Creates test data
├── test_dpi.pcap              # Sample capture with various traffic
├── WINDOWS_SETUP.md           # Windows installation and setup guide
└── README.md                  # This file!
```

---

## 5. The Journey of a Packet — Simple Version

Let's trace a single packet through `main_working.cpp` step by step.

### Step 1: Read PCAP File

```cpp
PcapReader reader;
reader.open("capture.pcap");
```

The PCAP file format looks like this:

```
┌────────────────────────────┐
│ Global Header (24 bytes)   │  ← Read once at start
├────────────────────────────┤
│ Packet Header (16 bytes)   │  ← Timestamp, length
│ Packet Data (variable)     │  ← Actual network bytes
├────────────────────────────┤
│ Packet Header (16 bytes)   │
│ Packet Data (variable)     │
├────────────────────────────┤
│ ... more packets ...       │
└────────────────────────────┘
```

The reader opens the file in binary mode, reads the 24-byte global header, and validates the magic number before processing any packets.

### Step 2: Read Each Packet

```cpp
while (reader.readNextPacket(raw)) {
    // raw.data  → the packet bytes
    // raw.header → timestamp and length
}
```

For each packet: read the 16-byte packet header, then read exactly `header.incl_len` bytes of packet data. Returns `false` when the file is exhausted.

### Step 3: Parse Protocol Headers

```cpp
PacketParser::parse(raw, parsed);
```

The parser walks the raw byte array layer by layer:

```
raw.data bytes:
[0–13]   Ethernet Header
[14–33]  IP Header
[34–53]  TCP Header
[54+]    Payload

After parsing:
parsed.src_ip    = "192.168.1.100"
parsed.dest_ip   = "172.217.14.206"
parsed.src_port  = 54321
parsed.dest_port = 443
parsed.protocol  = 6 (TCP)
parsed.has_tcp   = true
```

**Ethernet Header (14 bytes):**
```
Bytes 0–5:   Destination MAC
Bytes 6–11:  Source MAC
Bytes 12–13: EtherType (0x0800 = IPv4)
```

**IP Header (20+ bytes):**
```
Byte 0:      Version (4 bits) + Header Length (4 bits)
Byte 9:      Protocol (6=TCP, 17=UDP)
Bytes 12–15: Source IP
Bytes 16–19: Destination IP
```

**TCP Header (20+ bytes):**
```
Bytes 0–1:  Source Port
Bytes 2–3:  Destination Port
Bytes 4–7:  Sequence Number
Bytes 8–11: Acknowledgment Number
Byte 12:    Data Offset (header length in 32-bit words)
Byte 13:    Flags (SYN, ACK, FIN, RST, etc.)
```

### Step 4: Create Five-Tuple and Look Up Flow

```cpp
FiveTuple tuple;
tuple.src_ip   = parseIP(parsed.src_ip);
tuple.dst_ip   = parseIP(parsed.dest_ip);
tuple.src_port = parsed.src_port;
tuple.dst_port = parsed.dest_port;
tuple.protocol = parsed.protocol;

Flow& flow = flows[tuple];  // Get or create
```

The flow table is a hash map: `FiveTuple → Flow`. If this 5-tuple has been seen before, we retrieve the existing flow state. If not, a new flow entry is created automatically. All packets of the same connection share one flow object.

### Step 5: Extract SNI (Deep Packet Inspection)

```cpp
if (pkt.tuple.dst_port == 443 && pkt.payload_length > 5) {
    auto sni = SNIExtractor::extract(payload, payload_length);
    if (sni) {
        flow.sni      = *sni;              // "www.youtube.com"
        flow.app_type = sniToAppType(*sni); // AppType::YOUTUBE
    }
}
```

The `SNIExtractor` looks inside the TLS record, navigates to the extensions section, and returns the hostname if the SNI extension (type `0x0000`) is present. See [Section 8](#8-how-sni-extraction-works) for the full binary walkthrough.

### Step 6: Check Blocking Rules

```cpp
if (rules.isBlocked(tuple.src_ip, flow.app_type, flow.sni)) {
    flow.blocked = true;
}
```

```cpp
// Check IP blacklist
if (blocked_ips.count(src_ip)) return true;

// Check app blacklist
if (blocked_apps.count(app)) return true;

// Check domain blacklist (substring match)
for (const auto& dom : blocked_domains) {
    if (sni.find(dom) != std::string::npos) return true;
}

return false;
```

### Step 7: Forward or Drop

```cpp
if (flow.blocked) {
    dropped++;
    // Packet is not written to output
} else {
    forwarded++;
    output.write(packet_header);
    output.write(packet_data);
}
```

### Step 8: Generate Report

```cpp
for (const auto& [tuple, flow] : flows) {
    app_stats[flow.app_type]++;
}
// Print breakdown per app
```

---

## 6. The Journey of a Packet — Multi-threaded Version

`dpi_mt.cpp` adds a parallel pipeline for high-throughput processing.

### Architecture

```
                    ┌─────────────────┐
                    │  Reader Thread  │
                    │  (reads PCAP)   │
                    └────────┬────────┘
                             │
              ┌──────────────┴──────────────┐
              │      hash(5-tuple) % 2      │
              ▼                             ▼
    ┌─────────────────┐           ┌─────────────────┐
    │   LB0 Thread    │           │   LB1 Thread    │
    └────────┬────────┘           └────────┬────────┘
             │                             │
      ┌──────┴──────┐               ┌──────┴──────┐
      ▼             ▼               ▼             ▼
┌──────────┐ ┌──────────┐   ┌──────────┐ ┌──────────┐
│FP0 Thread│ │FP1 Thread│   │FP2 Thread│ │FP3 Thread│
│(FastPath)│ │(FastPath)│   │(FastPath)│ │(FastPath)│
└──────────┘ └──────────┘   └──────────┘ └──────────┘
      │            │               │            │
      └────────────┴───────────────┴────────────┘
                          │
                    Output Queue
                          │
               ┌──────────────────┐
               │  Writer Thread   │
               │ (writes to PCAP) │
               └──────────────────┘
```

### Why Consistent Hashing?

The same 5-tuple always hashes to the same Fast Path thread, so one FP owns the entire lifetime of a flow — no locking needed on the flow table.

```
Connection: 192.168.1.100:54321 → 142.250.185.206:443

Packet 1 (SYN)          → hash → FP2
Packet 2 (SYN-ACK)      → hash → FP2  (same!)
Packet 3 (Client Hello) → hash → FP2  (same!)
Packet 4 (Data)         → hash → FP2  (same!)
```

### Reader Thread

```cpp
while (reader.readNextPacket(raw)) {
    Packet pkt = createPacket(raw);
    size_t lb_idx = hash(pkt.tuple) % num_lbs;
    lbs_[lb_idx]->queue().push(pkt);
}
```

### Load Balancer Thread

```cpp
void LoadBalancer::run() {
    while (running_) {
        auto pkt = input_queue_.pop();
        size_t fp_idx = hash(pkt.tuple) % num_fps_;
        fps_[fp_idx]->queue().push(pkt);
    }
}
```

### Fast Path Thread

```cpp
void FastPath::run() {
    while (running_) {
        auto pkt = input_queue_.pop();
        Flow& flow = flows_[pkt.tuple];  // private table, no lock needed

        classifyFlow(pkt, flow);

        if (rules_->isBlocked(pkt.tuple.src_ip, flow.app_type, flow.sni)) {
            stats_->dropped++;
        } else {
            output_queue_->push(pkt);
        }
    }
}
```

### Output Writer Thread

```cpp
void outputThread() {
    while (running_ || output_queue_.size() > 0) {
        auto pkt = output_queue_.pop();
        output_file.write(packet_header);
        output_file.write(pkt.data);
    }
}
```

### Thread-Safe Queue

```cpp
template<typename T>
class TSQueue {
    std::queue<T>           queue_;
    std::mutex              mutex_;
    std::condition_variable not_empty_;

    void push(T item) {
        std::lock_guard<std::mutex> lock(mutex_);
        queue_.push(item);
        not_empty_.notify_one();   // wake up a waiting consumer
    }

    T pop() {
        std::unique_lock<std::mutex> lock(mutex_);
        not_empty_.wait(lock, [&]{ return !queue_.empty(); });
        T item = queue_.front();
        queue_.pop();
        return item;
    }
};
```

`push()` signals waiting consumers; `pop()` sleeps on a condition variable instead of busy-looping. The mutex ensures only one thread touches the queue at a time.

---

## 7. Deep Dive: Each Component

### `pcap_reader.h` / `pcap_reader.cpp`

Reads network captures saved by Wireshark or `tcpdump`.

```cpp
struct PcapGlobalHeader {
    uint32_t magic_number;   // 0xa1b2c3d4 identifies PCAP format
    uint16_t version_major;  // Usually 2
    uint16_t version_minor;  // Usually 4
    uint32_t snaplen;        // Max captured packet size
    uint32_t network;        // 1 = Ethernet
};

struct PcapPacketHeader {
    uint32_t ts_sec;         // Timestamp (seconds)
    uint32_t ts_usec;        // Timestamp (microseconds)
    uint32_t incl_len;       // Bytes stored in file
    uint32_t orig_len;       // Original packet size on wire
};
```

Key methods: `open(filename)`, `readNextPacket(raw)`, `close()`.

---

### `packet_parser.h` / `packet_parser.cpp`

Extracts protocol fields from raw bytes.

```cpp
bool PacketParser::parse(const RawPacket& raw, ParsedPacket& parsed) {
    parseEthernet(...);   // MACs, EtherType
    parseIPv4(...);       // IPs, protocol, TTL
    parseTCP(...);        // ports, flags, sequence numbers
    // OR
    parseUDP(...);        // ports
}
```

**Network Byte Order:** Network protocols are big-endian; your CPU may be little-endian. We use standard POSIX conversions:

```cpp
uint16_t port = ntohs(*(uint16_t*)(data + offset));  // 16-bit
uint32_t seq  = ntohl(*(uint32_t*)(data + offset));  // 32-bit
```

---

### `sni_extractor.h` / `sni_extractor.cpp`

Extracts domain names from TLS Client Hellos and HTTP Host headers.

```cpp
// TLS (HTTPS traffic)
std::optional<std::string> SNIExtractor::extract(
    const uint8_t* payload, size_t length);

// HTTP (plaintext traffic)
std::optional<std::string> HTTPHostExtractor::extract(
    const uint8_t* payload, size_t length);
```

---

### `types.h` / `types.cpp`

Defines the core data structures used throughout the engine.

```cpp
struct FiveTuple {
    uint32_t src_ip, dst_ip;
    uint16_t src_port, dst_port;
    uint8_t  protocol;
    bool operator==(const FiveTuple&) const;
};

enum class AppType {
    UNKNOWN, HTTP, HTTPS, DNS,
    GOOGLE, YOUTUBE, FACEBOOK, /* ... */
};

AppType sniToAppType(const std::string& sni) {
    if (sni.find("youtube")  != std::string::npos) return AppType::YOUTUBE;
    if (sni.find("facebook") != std::string::npos) return AppType::FACEBOOK;
    // ...
}
```

---

## 8. How SNI Extraction Works

### The TLS Handshake

```
┌──────────┐                              ┌──────────┐
│  Browser │                              │  Server  │
└────┬─────┘                              └────┬─────┘
     │                                         │
     │──── Client Hello ──────────────────────►│
     │     (SNI: www.youtube.com, plaintext!)  │
     │                                         │
     │◄─── Server Hello ───────────────────────│
     │     (certificate)                       │
     │                                         │
     │══════════ Encrypted from here ══════════│
```

We can **only** extract the SNI from the Client Hello — everything after is encrypted.

### TLS Client Hello Binary Structure

```
Byte 0:      Content Type = 0x16 (Handshake)
Bytes 1–2:   Version = 0x0301 (TLS 1.0 record layer)
Bytes 3–4:   Record Length

Byte 5:      Handshake Type = 0x01 (Client Hello)
Bytes 6–8:   Handshake Length

Bytes 9–10:  Client Version
Bytes 11–42: Random (32 bytes)
Byte 43:     Session ID Length (N)
Bytes 44…:   Session ID (N bytes)
             Cipher Suites Length + Cipher Suites
             Compression Methods Length + Methods

Extensions Length (2 bytes)
  For each extension:
    Extension Type   (2 bytes)
    Extension Length (2 bytes)
    Extension Data

SNI Extension — Type 0x0000:
    SNI List Length  (2 bytes)
    SNI Type = 0x00  (hostname)
    SNI Length       (2 bytes)
    SNI Value        → "www.youtube.com"  ← THE GOAL
```

### Extraction Code (Simplified)

```cpp
std::optional<std::string> SNIExtractor::extract(
    const uint8_t* payload, size_t length
) {
    if (payload[0] != 0x16) return std::nullopt;  // Not a handshake record
    if (payload[5] != 0x01) return std::nullopt;  // Not a Client Hello

    size_t offset = 43;

    // Skip Session ID
    uint8_t session_len = payload[offset];
    offset += 1 + session_len;

    // Skip Cipher Suites
    uint16_t cipher_len = readUint16BE(payload + offset);
    offset += 2 + cipher_len;

    // Skip Compression Methods
    uint8_t comp_len = payload[offset];
    offset += 1 + comp_len;

    // Walk extensions
    uint16_t ext_len = readUint16BE(payload + offset);
    offset += 2;
    size_t ext_end = offset + ext_len;

    while (offset + 4 <= ext_end) {
        uint16_t ext_type     = readUint16BE(payload + offset);
        uint16_t ext_data_len = readUint16BE(payload + offset + 2);
        offset += 4;

        if (ext_type == 0x0000) {  // SNI extension found
            uint16_t sni_len = readUint16BE(payload + offset + 3);
            return std::string((char*)(payload + offset + 5), sni_len);
        }
        offset += ext_data_len;
    }

    return std::nullopt;
}
```

---

## 9. How Blocking Works

### Rule Types

| Rule | Example | Blocks |
|---|---|---|
| IP | `192.168.1.50` | All traffic from that source |
| App | `YouTube` | All YouTube connections |
| Domain | `tiktok` | Any SNI containing "tiktok" |

### Decision Flow

```
Packet arrives
      │
      ▼
Is source IP blocked? ──Yes──► DROP
      │No
      ▼
Is app type blocked?  ──Yes──► DROP
      │No
      ▼
Does SNI match a
blocked domain?       ──Yes──► DROP
      │No
      ▼
  FORWARD
```

### Flow-Based Blocking

Blocking happens at the **flow** level, not the individual packet level:

```
Connection to www.youtube.com:
  Packet 1 (SYN)          → No SNI yet  → FORWARD
  Packet 2 (SYN-ACK)      → No SNI yet  → FORWARD
  Packet 3 (ACK)          → No SNI yet  → FORWARD
  Packet 4 (Client Hello) → SNI found: www.youtube.com
                          → App: YOUTUBE (blocked!)
                          → Flow marked BLOCKED → DROP
  Packet 5+               → Flow is BLOCKED    → DROP
```

We can't identify the app until the Client Hello arrives. Once identified, every subsequent packet in that flow is dropped. The connection will time out on the client side.

---

## 10. Building and Running

### Prerequisites

- **macOS or Linux**
- `g++` ≥ 8 or `clang++` ≥ 7 with C++17 support
- No external libraries required

### Build

**Single-threaded version:**
```bash
g++ -std=c++17 -O2 -I include -o dpi_simple \
    src/main_working.cpp \
    src/pcap_reader.cpp \
    src/packet_parser.cpp \
    src/sni_extractor.cpp \
    src/types.cpp
```

**Multi-threaded version:**
```bash
g++ -std=c++17 -pthread -O2 -I include -o dpi_engine \
    src/dpi_mt.cpp \
    src/pcap_reader.cpp \
    src/packet_parser.cpp \
    src/sni_extractor.cpp \
    src/types.cpp
```

### Run

```bash
# Basic
./dpi_engine input.pcap output.pcap

# With blocking rules
./dpi_engine input.pcap output.pcap \
    --block-app YouTube \
    --block-app TikTok \
    --block-ip 192.168.1.50 \
    --block-domain facebook

# Custom thread count (multi-threaded only)
./dpi_engine input.pcap output.pcap --lbs 4 --fps 4
# 4 LB threads × 4 FP threads = 16 processing threads
```

### Generate Test Data

```bash
python3 generate_test_pcap.py
# Creates test_dpi.pcap with a variety of sample traffic
```

---

## 11. Understanding the Output

### Sample Output

```
╔══════════════════════════════════════════════════════════════╗
║              DPI ENGINE v2.0 (Multi-threaded)                ║
╠══════════════════════════════════════════════════════════════╣
║ Load Balancers:  2    FPs per LB:  2    Total FPs:  4        ║
╚══════════════════════════════════════════════════════════════╝

[Rules] Blocked app: YouTube
[Rules] Blocked IP: 192.168.1.50

[Reader] Processing packets...
[Reader] Done reading 77 packets

╔══════════════════════════════════════════════════════════════╗
║                      PROCESSING REPORT                       ║
╠══════════════════════════════════════════════════════════════╣
║ Total Packets:                77                             ║
║ Total Bytes:                5738                             ║
║ TCP Packets:                  73                             ║
║ UDP Packets:                   4                             ║
╠══════════════════════════════════════════════════════════════╣
║ Forwarded:                    69                             ║
║ Dropped:                       8                             ║
╠══════════════════════════════════════════════════════════════╣
║ THREAD STATISTICS                                            ║
║   LB0 dispatched:             53                             ║
║   LB1 dispatched:             24                             ║
║   FP0 processed:              53                             ║
║   FP1 processed:               0                             ║
║   FP2 processed:               0                             ║
║   FP3 processed:              24                             ║
╠══════════════════════════════════════════════════════════════╣
║                  APPLICATION BREAKDOWN                       ║
╠══════════════════════════════════════════════════════════════╣
║ HTTPS          39  50.6% ##########                          ║
║ Unknown        16  20.8% ####                                ║
║ YouTube         4   5.2% # (BLOCKED)                         ║
║ DNS             4   5.2% #                                   ║
║ Facebook        3   3.9%                                     ║
╚══════════════════════════════════════════════════════════════╝

[Detected Domains/SNIs]
  www.youtube.com  → YouTube
  www.facebook.com → Facebook
  www.google.com   → Google
  github.com       → GitHub
```

### Output Sections Explained

| Section | Meaning |
|---|---|
| Configuration | Number of threads created |
| Rules | Active blocking rules |
| Total Packets | Packets read from the input file |
| Forwarded | Packets written to the output PCAP |
| Dropped | Packets blocked (not written) |
| Thread Statistics | Per-thread work distribution |
| Application Breakdown | Traffic classification results |
| Detected SNIs | Domain names found via TLS/HTTP inspection |

---

## 12. Extending the Project

### Add More App Signatures

```cpp
// In types.cpp
if (sni.find("twitch") != std::string::npos)
    return AppType::TWITCH;
```

### Add Bandwidth Throttling

```cpp
// Instead of dropping, delay the packet
if (shouldThrottle(flow)) {
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
}
```

### Add a Live Statistics Thread

```cpp
void statsThread() {
    while (running_) {
        printCurrentStats();
        std::this_thread::sleep_for(std::chrono::seconds(1));
    }
}
```

### Add QUIC / HTTP3 Support

QUIC runs over UDP on port 443. The SNI is present in the Initial packet but encrypted differently from TLS — a good follow-on challenge.

### Add Persistent Rules

Save and load blocking rules from a config file so they survive restarts.

---

## Concepts Demonstrated

- Binary protocol parsing (Ethernet, IPv4, TCP, UDP, TLS)
- Network byte order (`ntohs`, `ntohl`)
- Stateful flow tracking with hash maps keyed on 5-tuple
- TLS handshake inspection and SNI extraction
- Multi-threaded producer-consumer pipeline
- Consistent hashing for lock-free flow table ownership
- Thread-safe queues with condition variables
- PCAP file format (global header + per-packet records)

---

## ⚠️ Disclaimer

This project is built for **educational purposes** to understand how network inspection and filtering systems work at a low level. It operates on offline PCAP captures only and does not intercept live traffic.

