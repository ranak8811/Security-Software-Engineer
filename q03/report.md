# External Exposure Report: Cluster-W and Cluster-P in Japan

**Date:** 2026-11-30  
**Scope:** Japan (`JP`) — Passive Telemetry Only  
**Platforms:** Shodan & Censys Platform  
**Dataset Reference:** `1BekuMZe4+UTK53NRKDp`

---

## 1. Executive Summary

This report assesses the external exposure of **Cluster-W** (`WP2SHELL`) and **Cluster-P** (`PHP2SHELL`) assets geolocated in **Japan (`JP`)** using passive scan data from **Shodan** and **Censys Platform**.

- **Cluster-W (`WP2SHELL`):** **0** hits on Shodan; **4** unique IPs on Censys Platform (`2` in HTTP response bodies, `0` in HTML titles, `4` in full-text search).
- **Cluster-P (`PHP2SHELL`):** **34** hits on Shodan general search (**60** in `http.html`, **1** in `http.title`); **218** hosts on Censys Platform full-text search (**194** in HTTP bodies, **2** in HTML titles). Cross-platform overlap was verified on shared hosts such as `172.104.98.xxx` (Tokyo, `AS63949`), though free-tier pagination caps prevent full deduplication across all 218+ hosts.
- **Key Takeaway:** Observed hits sit primarily on `443/tcp` and `80/tcp` in **Tokyo** and **Osaka**, concentrated in AWS (`AS16509`), SAKURA Internet (`AS9370`), Microsoft Azure (`AS8075`), NTT/OCN (`AS4713`), and Akamai/Linode (`AS63949`). Crucially, most inspectable banners point to defensive/informational noise—patched PHP builds (`PHP/7.4.33-php2shell-fix`), canary honeypots (`php2shell-canary`), vendor check pages, and CVE write-ups—rather than confirmed active webshells.

---

## 2. Methodology

### 2.1 Passive Scope & Dataset Reference
- **Dataset Reference:** `1BekuMZe4+UTK53NRKDp`
- **Collection Window:** `2026-11-29 18:28 – 18:50 UTC` (`2026-11-30 00:28 – 00:50 +06:00`)
- **Passive Constraint:** All data comes strictly from Shodan and Censys indexes. No direct HTTP requests, port scans, browser visits, or exploitation attempts were sent to any discovered IP.
- **Platform Note:** Because legacy Censys Search (`search.censys.io`) is retired for free-tier accounts, Censys queries were run on **Censys Platform** (`platform.censys.io`) using **CenQL** syntax.

### 2.2 Queries Executed

| Cluster | Platform | Query | Raw Hits |
| :--- | :--- | :--- | :---: |
| **Cluster-W** | Shodan | `country:"JP" "WP2SHELL"` | **0** |
| **Cluster-W** | Shodan | `country:"JP" http.html:"WP2SHELL"` | **0** |
| **Cluster-W** | Shodan | `country:"JP" http.title:"WP2SHELL"` | **0** |
| **Cluster-W** | Censys | `host.location.country_code: "JP" and host.services.endpoints.http.body: "WP2SHELL"` | **2** |
| **Cluster-W** | Censys | `host.location.country_code: "JP" and host.services.endpoints.http.html_title: "WP2SHELL"` | **0** |
| **Cluster-W** | Censys | `host.location.country_code: "JP" and "WP2SHELL"` | **4** |
| **Cluster-P** | Shodan | `country:"JP" "PHP2SHELL"` | **34** |
| **Cluster-P** | Shodan | `country:"JP" http.html:"PHP2SHELL"` | **60** |
| **Cluster-P** | Shodan | `country:"JP" http.title:"PHP2SHELL"` | **1** |
| **Cluster-P** | Censys | `host.location.country_code: "JP" and host.services.endpoints.http.body: "PHP2SHELL"` | **194** |
| **Cluster-P** | Censys | `host.location.country_code: "JP" and host.services.endpoints.http.html_title: "PHP2SHELL"` | **2** |
| **Cluster-P** | Censys | `host.location.country_code: "JP" and "PHP2SHELL"` | **218** |

### 2.3 False-Positive Filtering
Matched banners were manually triaged to separate real exposure signals (custom runtime headers, canary endpoints) from benign references (blog tags, CVE articles, vendor check pages, and `-php2shell-fix` patched headers). IPs and ASNs were compared across both platforms to spot overlap.

---

## 3. Quantitative Breakdown

### 3.1 Exposure Summary (`JP`)

| Cluster | Shodan (Max) | Censys (Max) | Verified Overlap | Estimated Unique IPs |
| :--- | :---: | :---: | :---: | :---: |
| **Cluster-W** | **0** | **4** (`2` HTTP body, `4` full-text) | **0** | **4** |
| **Cluster-P** | **60** (`http.html`), **34** (general), **1** (`http.title`) | **218** (full-text), **194** (HTTP body), **2** (`html_title`) | **≥1** (`172.104.98.xxx`; capped by free-tier pagination) | **218 – 277** |

### 3.2 Ports, Providers & Geography
- **Ports:**
  - *Shodan (`Cluster-P`):* `443/tcp` (44 `http.html`, 22 general), `80/tcp` (16 `http.html`, 10 general), `8083/tcp` (1), `8090/tcp` (1).
  - *Censys (`Cluster-W`):* `80/tcp` (4), `22/tcp` (3), `443/tcp` (3).
  - *Censys (`Cluster-P`):* `443/tcp` (179), `80/tcp` (161), `22/tcp` (64), `25/tcp` (41), `110/tcp` (32).
- **Top ASNs:**
  - **AWS (`AS16509`):** 27 combined hits in Shodan `PHP2SHELL` general facets; 78 hosts in Censys `Cluster-P`, 1 in `Cluster-W`.
  - **SAKURA Internet (`AS9370`):** 30 hosts in Censys `Cluster-P` (16 `SAKURA-A`, 14 `SAKURA-B`; 14/14 in HTTP body), 5 in Shodan `http.html`, 1 in Censys `Cluster-W`.
  - **Microsoft (`AS8075`):** 15 hits in Shodan `http.html`, 13 in Censys `Cluster-P`.
  - **NTT DOCOMO BUSINESS / OCN (`AS4713`):** 14 hosts in Censys `Cluster-P`.
  - **Others:** Akamai/Linode (`AS63949`), Vultr (`AS20473`), Xserver (`AS131965`), Google (`AS396982`), Oracle (`AS31898`).
- **Cities:** Heavily concentrated in **Tokyo** (52/60 Shodan `http.html`, 30/34 Shodan general, 4/4 Censys `Cluster-W`), with smaller counts in **Osaka**, **Kyoto**, **Kawasaki**, **Tōmi**, and **Ōi**.

---

## 4. Representative Findings

### 4.1 Cluster-W — `W-01` (`160.16.95.xxx`, `AS9370` SAKURA-B, Tokyo)
- **Observation:** On `2026-11-29T15:49:19Z`, Censys indexed `80/tcp` and `443/tcp` HTTP bodies containing `tag-wp2shell`.
- **Inference:** Appears to be a WordPress blog/news tag attribute referencing Cluster-W, not an active webshell.
- **Confidence:** `Low` (likely false positive / informational tag).
- **Evidence:**
  ```text
  Platform: Censys Platform (2026-11-29T15:49:19.346433326Z)
  Field: host.services.endpoints.http.body (80/HTTP, 443/HTTP)
  Snippet: g-dns tag-wp2shell">\r\n\t\r\n\t<h
  ```

### 4.2 Cluster-W — `W-02` (`18.176.232.xxx`, `AS16509` AWS, Tokyo)
- **Observation:** On `2026-11-29T14:57:02Z`, Censys indexed an HTTPS (`443/tcp`) body containing `wordpress-wp2shell-cve-2026-`.
- **Inference:** URL/slug pattern points to a CVE write-up or security advisory hosted on AWS Tokyo rather than a live webshell.
- **Confidence:** `Low` (informational advisory reference).
- **Evidence:**
  ```text
  Platform: Censys Platform (2026-11-29T14:57:02.473274731Z)
  Field: host.services.endpoints.http.body (443/HTTP)
  Snippet: wordpress-wp2shell-cve-2026-
  ```

### 4.3 Cluster-P — `P-01` (`66.42.39.xxx`, `AS20473` Vultr, Ōi)
- **Observation:** On `2026-11-28T17:08:00Z`, Shodan indexed an `HTTP/1.1 200 OK` response on `80/tcp` with header `Server: php2shell-canary` (`Content-Length: 10`).
- **Inference:** Almost certainly a research honeypot or defensive canary simulating Cluster-P rather than a compromised production host.
- **Confidence:** `Med` (exact telemetry match; inferred canary).
- **Evidence:**
  ```text
  HTTP/1.1 200 OK
  Server: php2shell-canary
  Content-Type: text/plain
  Content-Length: 10
  Connection: close
  ```

### 4.4 Cluster-P — `P-02` (`13.231.102.xxx`, `AS16509` AWS, Tokyo)
- **Observation:** On `2026-11-28T09:37:10Z`, Shodan indexed an `HTTP/1.1 302 Found` redirect to `/login` on Apache `2.4.57` advertising `X-Powered-By: PHP/7.4.33-php2shell-fix`. (A matching `HP/7.4.33-php2shell-fix` string also appeared on `13.112.200.xxx` in Censys.)
- **Inference:** Indicates a custom-patched PHP 7.4.33 build (`-php2shell-fix`) deployed to mitigate Cluster-P, though the `X-Powered-By` header still leaks exact patch-level metadata.
- **Confidence:** `High` (direct HTTP header evidence of Cluster-P remediation).
- **Evidence:**
  ```text
  HTTP/1.1 302 Found
  Date: Sat, 28 Nov 2026 09:37:10 GMT
  Server: Apache/2.4.57 () OpenSSL/1.0.2k-fips
  X-Powered-By: PHP/7.4.33-php2shell-fix
  Cache-Control: no-cache, private
  Location: https://13.231.102.xxx/login
  ```

### 4.5 Cluster-P — `P-03` (`172.104.98.xxx`, `AS63949` Akamai/Linode, Tokyo — Cross-Platform Overlap)
- **Observation:** Seen on both Shodan (`2026-11-27T12:29:14Z`, `http.title:"PHP2SHELL"`) and Censys (`2026-11-29T10:48:00Z`, `html_title`), serving `200 OK` on `80/443` with title `php2shell Vulnerability Check | Cloudbric` on `nginx` (`*.cloudbric.com` cert).
- **Inference:** Legitimate security vendor vulnerability-check page—a good example of defensive tooling surfacing in title-based searches.
- **Confidence:** `High` (corroborated across both platforms).
- **Evidence:**
  ```text
  HTTP/1.1 200 OK
  Server: nginx
  Date: Fri, 27 Nov 2026 12:29:14 GMT
  Content-Type: text/html; charset=utf-8
  Content-Length: 1280
  Title: php2shell Vulnerability Check | Cloudbric
  ```

---

## 5. Risks & Recommendations for Japan

- **Risks:**
  1. **RCE & Data Breach (APPI):** Any genuinely compromised **Cluster-W** or **Cluster-P** host enables arbitrary code execution and data theft, triggering Japan's **APPI** breach-notification requirements.
  2. **VPS/Cloud Abuse:** Compromised nodes in major Japanese ASNs (`AS16509`, `AS9370`, `AS63949`, `AS20473`) are prime targets for phishing/C2 staging.
  3. **Header Leakage:** Custom patch strings (`PHP/7.4.33-php2shell-fix`) let attackers fingerprint patch status across neighbouring hosts.
- **Recommendations:**
  1. **Triage & Rotate:** Isolate suspected hosts, inspect web roots for unauthorized PHP/WordPress files, preserve logs, and rotate credentials.
  2. **Harden & Strip Headers:** Keep WordPress/PHP patched, disable unused `exec`/`shell_exec`/`system` functions, and set `expose_php = Off` in `php.ini`.
  3. **Continuous EASM & JPCERT/CC:** Filter known advisory/canary noise from passive alerts and coordinate takedowns with Japanese ISPs and **JPCERT/CC**.

---

## 6. Caveats

1. **Snapshot Staleness:** Indexed banners reflect past crawl times; hosts may already be patched or reassigned.
2. **Shared Hosting:** One IPv4 in Japanese hosting (`SAKURA`, `Xserver`, `AWS`) often serves many virtual hosts, skewing IP-level attribution.
3. **Canaries, Labs & Noise:** Honeypots (`php2shell-canary`), labs (`PHP2Shell Lab`), mitigation configs (`99-php2shell-mitigatio`), and CVE/blog pages inflate raw keyword totals.
4. **Free-Tier Pagination:** Account caps prevent full IP-by-IP deduplication across the 218 Censys and 60 Shodan `Cluster-P` hits, and Censys Legacy Search retirement required CenQL on Censys Platform.
