# graphify × RDQA-Analysis 整合計畫（Log Analysis）

> 分支：`feat/log-analysis` ｜ 撰寫日期：2026-06-26
> 目標：把 graphify 從「程式碼知識圖譜工具」爆改成也能吃 `.log / .conf / .status / 遙測` 檔案，
> 並設計它與 RDQA-Analysis（`backend-rs/crates/rdqa-core` Rust parser + SvelteKit 前端）的整合路線。

本文件四個部分：
1. [架構改動清單（已完成 + 待做）](#1-架構改動清單)
2. [與 Rust parser 的整合方案比較](#2-與-rust-parser-的整合方案比較)
3. [UI 呈現 mockup（文字版）](#3-ui-呈現-mockup文字版)
4. [技術風險評估](#4-技術風險評估)

---

## 0. 一句話結論

graphify 的 log parser 是**粗粒度的關係 triage**，RDQA 的 Rust parser 是**細粒度的欄位級精確抽取**——
兩者不是競爭關係而是互補關係。推薦走**漸進式三階段**：

- **近期**：Option A（互補雙工具，零風險先出貨）
- **中期**：Option B（RDQA 的 `ParseResult` → graphify node 的 adapter，價值最大化）
- **長期**：Option C（graphify 的 community／correlation 回饋給 RDQA 的 Diagnosis 引擎）

決定性理由：我新寫的 log parser 的 docstring 自己就寫了「the RDQA Rust parser does the precise
field-level extraction」。所以終局必然是 **B：不要在 parsing 上競爭，要在 graph 層組合**。

---

## 1. 架構改動清單

### 1.1 graphify 的設計脈絡（為什麼這樣改）

graphify 既有 pipeline（見 `ARCHITECTURE.md`）：

```
detect() → extract() → build_graph() → cluster() → analyze() → report() → export()
```

- `extract()` 走的是 **tree-sitter AST** 路線（12,914 行的 `extract.py`，`_DISPATCH` 把副檔名映射到 extractor）。
- Log 沒有 AST，所以**不能**走 tree-sitter；必須手寫 line/record parser。
- 關鍵觀察：`detect.FileType`（CODE/DOCUMENT/…）只決定「走確定性解析 vs 走 LLM」這個**路由**；
  node 自身的 `file_type` 屬性是**語意**，兩者解耦。因此我把 log 檔案分類成 `FileType.CODE`
  （走確定性 `extract()`，零 orchestration 改動），但產出的 node 帶 `file_type="log"` + 豐富 metadata。

### 1.2 ✅ 已完成（本分支）

| # | 檔案 | 改動 | 對應需求 |
|---|------|------|----------|
| 1 | **`graphify/log_analysis.py`**（新檔，~640 行，**零 graphify 內部相依**，可獨立單元測試） | log 子系統核心 | Phase 2 全部 |
| 1a | └ `tag_path_semantics()` | Linux 路徑語意 tagger：`/proc→system_state`、`/etc /cfg→configuration`、`/var/log→historical_log`、`/sys→hardware_interface`、`/dp_debugfs /sys/kernel/debug→dataplane_debug`；含 Windows 反斜線正規化與 basename fallback（archive 攤平後的 `meminfo`） | Phase 2.3 |
| 1b | └ `normalize_timestamp()` | 時間正規化到 UTC：ISO-8601（含 `Z`／`+08:00` offset）、`空白／逗號毫秒`、BSD syslog（`May 21 12:34:56`，無年份→注入）、epoch 秒／毫秒 | Phase 2.4 |
| 1c | └ `normalize_severity()` / `infer_severity()` | severity 正規化：RFC5424 數字 priority(0–7) + 關鍵字（emerg/crit/err/warn/…）→ canonical（critical/error/warning/notice/info/debug） | Phase 2.2 |
| 1d | └ `sniff_log_format()` | 內容嗅探 fallback：JSON-per-line → `jsonl`、JSON array 開頭 → `status_log`、timestamp+severity 前綴 → `syslog`、逗號表頭 → `csv` | Phase 2.1 |
| 1e | └ `parse_syslog()` | syslog parser → `log_file`→`process`→`log_event`→`severity` 節點；抽 timestamp/severity/facility(priority)/process/pid/message | Phase 2.2 |
| 1f | └ `parse_jsonl()` | 每行一個 JSON object；`service/logger/component` 變共享 entity node，事件共用 | Phase 2.2 |
| 1g | └ `parse_status_log()` | EdgeIPS `status.log`（JSON array of telemetry）→ `telemetry` node + top-level 數值 `metric` node + `reports` 邊帶 value | Phase 2.2 |
| 1h | └ `parse_csv()` | CSV 表頭→欄位 node，自動辨識時間欄 | Phase 2.1 |
| 1i | └ `correlate_temporal()` | **graphify 全新能力**：跨檔事件 ±5s → `temporal_correlation` 邊（INFERRED、依時間差加權、per-node/全域上限防爆炸、僅跨檔） | Phase 2.4 |
| 1j | └ 每個 node 帶 `source_file / line_range / source_location / timestamp / timestamp_range / epoch / entity_type / severity / path_semantics` | 符合 spec | Phase 2.2 |
| 2 | `graphify/detect.py` | `LOG_EXTENSIONS = {.log,.conf,.cfg,.status,.csv}`；`classify_file()` 對 log 副檔名 → CODE；無副檔名檔案經 `_looks_like_log()`（路徑語意 OR 內容嗅探）判斷（`/proc/meminfo` 等） | Phase 2.1 |
| 3 | `graphify/extract.py` | `_DISPATCH` 註冊 5 個 log 副檔名 → `extract_log`；`_get_extractor()` 加無副檔名內容嗅探 fallback；`extract()` 聚合後跑 `correlate_temporal()`（env `GRAPHIFY_TEMPORAL_WINDOW_S` 可調）；**gate 掉 tree-sitter 硬性需求**（純 log corpus 不需安裝 AST 工具鏈即可解析） | Phase 2.1/2.4 |
| 4 | `graphify/validate.py` | `VALID_FILE_TYPES` 加 `"log"` | schema |
| 5 | `graphify/build.py` | `build_from_json()` 的 file_type allow-list 加 `"log"`（否則被改寫成 concept） | schema |
| 6 | `tests/test_log_analysis.py`（新檔） | **44 個測試**全綠（path-semantics / timestamp / severity / sniff / 4 parser / 溫度相關 / routing） | 品質 |
| 7 | `examples/log-demo/`（新檔） | EdgeIPS 風格 demo corpus + 匯出的 `graph.json` 產物 | 可驗證 |

**驗證結果**（`examples/log-demo`，5 檔跨 3 種格式）：

```
NODES: 42  EDGES: 80
entity_type: log_file:5  log_event:11  service:4  telemetry:5  metric:10  process:5  severity:2
relations:   contains:14  temporal_correlation:43  logged:11  reports:10  has_severity:2
communities: 8
```

temporal correlation 把三個獨立 log 串成一條事故因果鏈（PSU 電壓掉 → NVMe timeout → OOM 殺 dp_engine →
dataplane 心跳消失 → watchdog 重開機），這是任何單檔 parser 都連不起來的：

```
12:03:14  PSU Module 2 vin sag   (messages.log) ~0.0s~ sensor VIN_2 alarm   (status.log)
12:03:15  nvme0 I/O timeout      (messages.log) ~0.05s~ storage error       (app.log) ~ nvme errors (status.log)
12:03:16  OOM: dp_engine killed  (messages.log) ~0.0s~ mem used_pct=98.4    (status.log)
12:03:48  device reboot          (messages.log) ~0.0s~ throughput=0         (status.log)
```

迴歸：既有測試的 13 個失敗在**乾淨 base 分支上也同樣失敗**（缺 `rapidfuzz`/`tree_sitter` 選用相依 +
Windows symlink 權限），與本分支改動無關。本分支淨增 44 個通過測試、零迴歸。

### 1.3 ⏳ 待做（本分支尚未做、整合需要）

| # | 項目 | 屬於 | 備註 |
|---|------|------|------|
| A | **`rdqa-core → graphify node` adapter**（Option B 核心） | 整合 | Rust 端新 module，把 `ParseResult` 各 vector 序列化成 graphify node/edge schema |
| B | RDQA 後端 `/api/archives/:id/graph` endpoint | 整合 | 回傳 graphify 圖（或觸發 graphify 跑完回存） |
| C | SvelteKit 新 tab：Correlation Graph / Causal Timeline / Anomaly Heatmap | UI | 需引入 graph 視覺化函式庫（前端目前完全沒有） |
| D | 時區策略統一（device local vs UTC） | 正確性 | 跨 log correlation 的前提，見 §4 |
| E | severity/facility 更完整（syslog facility 0–23、structured-data RFC5424） | parser 深化 | 目前 facility 以 priority 推 severity，未拆 facility 維度 |
| F | log 專屬的 `analyze()` 維度（時間異常聚集、突發 burst 偵測） | 分析 | 目前沿用通用 god_nodes/community |
| G | PII/機敏資料 redaction（IP、帳密、序號）在匯出前 | 安全 | graph 產物常被 commit／分享，見 §4 |
| H | 把 graph 層（temporal correlation + community）**移植到 Rust** 的可行性評估 | 部署 | 消除 Python runtime 相依，見 §2.4 |

---

## 2. 與 Rust parser 的整合方案比較

### 2.0 兩個系統的本質差異（這決定一切）

| 維度 | graphify（log parser） | RDQA `rdqa-core` |
|------|------------------------|------------------|
| 抽取粒度 | 粗（triage：file/process/event/telemetry/metric） | 細（每個 NVMe SMART 欄位、每個 sensor 帶 unit/alarm、PSU 每模組 vin/vout） |
| 取向 | **關係**（誰跟誰連、誰跟誰同時發生） | **數值時序**（每個 metric 隨時間的值，餵 uplot） |
| 跨檔關聯 | ✅ 一級公民（`temporal_correlation` 邊） | ❌ 各 section 解析進各自 SQL table，只靠 `archive_id`+`timestamp` join |
| 社群／聚類 | ✅ Leiden community detection | ❌ 無 |
| 路徑語意 | ✅ configured vs observed vs historical | ❌ 無 |
| 圖查詢／路徑解釋 | ✅ god nodes / path / explain | ❌ 無 |
| 格式覆蓋深度 | 中（通用 syslog/jsonl/status/csv） | 高（year inference、boot-session、tar.gz/bzip2、Windows event log） |
| 時間正確性 | 中（BSD syslog 假設今年） | 高（RTC anchor + archive 建立時間推年份） |
| 持久化 / API | 無（檔案產物 graph.json/html） | SQLite + REST + LTTB 降採樣 |
| 執行環境 | Python | Rust（含靜態前端由 Rust binary serve） |

一句話：**RDQA 把「值」抽得比 graphify 好太多；graphify 把「關係」連得是 RDQA 完全沒有的。**

`rdqa-core` 公開 API（事實依據）：

```rust
pub fn parse_archive(archive_id: i32, path: &Path) -> Result<ParseResult>
pub fn parse_lines<I: Iterator<Item=String>>(archive_id: i32, lines: I) -> ParseResult

pub struct ParseResult {            // 全 serde::Serialize
    cycle_count: usize,
    memory_rows:  Vec<MemorySnapshot>,   process_rows: Vec<ProcessSnapshot>,
    disk_rows:    Vec<DiskSnapshot>,     cpu_rows:     Vec<CpuSnapshot>,
    device_rows:  Vec<DeviceStatus>,     sensor_rows:  Vec<SensorSnapshot>,
    nvme_rows:    Vec<NvmeSnapshot>,     psu_rows:     Vec<PsuSnapshot>,
    elog_rows:    Vec<NvmeElogEvent>,    event_rows:   Vec<SystemEvent>,
}
// 每個 snapshot 都帶 (archive_id, timestamp: NaiveDateTime, ...metrics)
// SystemEvent 還帶 category(boot/oom/kernel_error/...) + severity(info/warning/critical)
```

`archive_id + timestamp` 是天然 join key——這正好是 graphify `temporal_correlation` 需要的 `epoch`。

---

### Option A — 互補雙工具（complementary）

graphify 當**前端 triage**：直接吃 archive 解開後的原始 log，產關係圖 + 異常聚類 + 跨 log 時間關聯。
RDQA 當**精確分析引擎**：產 metric 時序圖。兩者並行跑在同一份原始資料上，使用者從 graphify 的一個
cluster（「這 8 個事件聚在一起」）pivot 到 RDQA 對應子系統/時間窗的精確圖表。鬆耦合，只共享 `archive_id`+時間窗。

```
archive.tar.gz ─┬─► graphify (Python)  ─► graph.json (關係/cluster/temporal)
                └─► rdqa-core (Rust)   ─► SQLite (精確 metric 時序)
                          共享 archive_id + time-range，UI 層交叉連結
```

- ➕ 對 RDQA 久經考驗的 parser **零改動**、零風險；各做各最擅長的；最快出貨。
- ➖ 同一份原始資料**被解析兩次**（重複成本）；graphify 重新解析 RDQA 已經解析得更好的 log；
  兩邊的關聯只能在 UI 層用 time-range 黏合，不是資料層的真關聯。

---

### Option B — Pipeline：RDQA → graphify（**推薦終局**）

把 RDQA 的 `ParseResult`（已經結構化的精確 snapshot）序列化成 JSON，**直接餵進 graphify 當 node**——
完全跳過 graphify 自己的 log parser。graphify 退化成純粹的「關係／correlation／community」層，疊在
RDQA 更優的抽取之上。

```
archive.tar.gz ─► rdqa-core (Rust, 精確抽取) ─► ParseResult
                        │  graph_export adapter（新）
                        ▼
                  graphify-nodes.json  ─► graphify build→cluster→analyze→export
                        │  (temporal_correlation 現在跑在「精確」timestamp + 型別化 entity 上)
                        ▼
                  graph.json / graph.html
```

adapter 的映射（具體）：

| RDQA 輸出 | graphify node | entity_type | 備註 |
|-----------|---------------|-------------|------|
| archive | 1 個 root node | `log_file` | god node |
| `DeviceStatus` | device node | `telemetry` | 帶 throughput/connection/boot_time |
| `NvmeSnapshot.node`（`/dev/nvme0n1`） | 每顆碟一個 node | `service`(device) | 跨 cycle 共享 → 自然成 hub |
| `SensorSnapshot.sensor_name`（`VIN_2`…） | 每個 sensor 一個 node | `metric` | 帶 unit/alarm |
| `PsuSnapshot.module`（`Module 1`） | 每模組一個 node | `service` | |
| `ProcessSnapshot.pid/command` | 每 process 一個 node | `process` | |
| `SystemEvent` | event node | `log_event` | category→relation、severity 直給 |
| `NvmeElogEvent` | event node | `log_event` | sequence_number 排序 |
| anomalies（RDQA 既有） | event node(嚴重) | `log_event` | severity |
| 各 snapshot 的 `timestamp` | → `epoch` | — | 餵 `correlate_temporal()` |

- ➕ **抽取品質（RDQA）× 關係分析（graphify）兩個最好的合體**；無重複解析；新增面只有一個 adapter；
  最關鍵——`temporal_correlation` 現在跑在 RDQA 的**精確 timestamp**（已做 year inference）和**型別化
  entity**（NVMe node、sensor_name、PSU module 變成一級節點）上，correlation 品質遠勝 Option A 的 raw line。
- ➖ 要寫 `ParseResult → node` adapter；graphify 的 ingestion 與 RDQA 輸出 schema 耦合（需 schema 版本欄位）；
  graphify 需要能吃「預先結構化的 node JSON」——它**已經有這條路**（`manifest_ingest.py` / 外部 node ingestion
  的既有機制），所以工程量集中在 Rust 端的 adapter。

> graphify 本來就提供了「吃外部結構化 node」的 ingestion 路徑，B 不需要動 graphify 的圖核心，
> 只需要 Rust 端吐對的 JSON——這是 B 比想像中便宜的原因。

---

### Option C — 回饋環：graphify → RDQA

graphify 的 community detection + 跨 log correlation 結果**回饋**給 RDQA，驅動它原本做不到的 cross-log
correlation。例：graphify 發現「PSU module 2 電壓事件」「NVMe ELOG 錯誤」「device reboot」在時間上聚成
同一個社群（diagnostic domain），把這個假設交回 RDQA 的 Diagnosis 引擎用精確資料驗證／量化。

- ➕ 閉環——graphify 的湧現結構引導 RDQA 的精確 drill-down；可升級現有 **Diagnosis tab** 變成
  「自動發現的關聯領域」而非寫死的規則。
- ➖ 最複雜；要 RDQA 能消費圖輸出並據以行動；效益取決於 graphify 能否穩定找到非顯而易見的關聯；
  有循環相依風險。

---

### 2.4 推薦路線（分階段，附理由）

```
近期 ──────────────► 中期 ──────────────► 長期
Option A             Option B             Option C
先出貨、零風險        adapter、價值最大化     回饋 Diagnosis、差異化
```

1. **近期：Option A** — 立刻能出貨，對 RDQA 零風險。graphify 當獨立 triage lens，UI 層用
   `archive_id` + 共享 time-range 連結。先讓使用者看到「跨 log 時間關聯圖」這個 RDQA 沒有的東西。
2. **中期：Option B** — 蓋 `rdqa-core → graphify node` adapter。價值在這裡複利：correlation 跑在型別化
   精確資料上。這也是 log parser docstring 自承的終局（「RDQA 做精確抽取」）。
3. **長期：Option C** — 把 community/correlation 餵回 Diagnosis 引擎。

**部署層的關鍵決策（待做 H）**：graphify 是 Python，RDQA 是 Rust + 靜態前端（由 Rust binary serve，
桌面版還用 Tauri）。要嘛 (a) 把 graphify Python 當 sidecar 跟著出貨，要嘛 (b) 把我新寫的**圖層移植到 Rust**
——`temporal_correlation` 在 Rust 是 trivial（一個 sliding window），community detection 有現成 Rust crate
（Louvain/Leiden）。因為我刻意把 `log_analysis.py` 寫得**小且零相依**，移植成本可控。**走 B/C 的話，把圖層
移植到 Rust 能徹底消除 Python runtime 相依**——這是強烈建議評估的策略點。

---

## 3. UI 呈現 mockup（文字版）

前端事實基礎（`frontend-svelte`，**這是 active app**，`frontend/` 是封存的 vanilla-JS 勿動）：
SvelteKit 2.57 + **Svelte 5（runes）** + adapter-static；單頁 + tab 切換（`app.svelte.ts` 的
`activeTab` store）；圖表全用 **uplot 1.6**（`UPlotChart.svelte` 包 canvas）；CPU 用 canvas heatmap；
狀態：`timeRange` store + `BrushBar` + URL state（可書籤）；後端 REST `/api/archives/:id/*`。
**目前 package.json 完全沒有 graph/network 視覺化函式庫**（無 d3/cytoscape/vis-network/sigma/force-graph）。

### 3.1 關聯圖（force-directed graph）— 新 tab「Correlation」

```
┌─ Correlation Graph ───────────────────────────── [community ▾] [entity ▾] ┐
│                                                                            │
│              (sensor:VIN_2)●━━━━━●(psu:Module2)          ● = node          │
│                    ┊  temporal      ┃ contains            大小 = degree     │
│                    ┊                ┃                      顏色 = community  │
│   (nvme0)●┄┄┄┄┄┄(OOM event)●━━━━●(dp_engine proc)        ┄ = temporal_corr │
│      ┃ logged      ┃ has_severity                         ━ = 結構邊         │
│   (event: I/O    (severity:critical)●                                       │
│    timeout)●                                                                 │
│                                                  [圖例] ◆device ▲sensor ●proc│
└────────────────────────────────────────────────────────────────────────────┘
```

- 資料：graphify `graph.json`（node 帶 `entity_type/severity/path_semantics/community`；edge 帶
  `relation/weight`）。
- 視覺編碼：顏色＝community；大小＝degree（god node 自然變大）；形狀／圖示＝entity_type；
  `temporal_correlation` 邊用**虛線**且粗細＝weight；結構邊（contains/logged/reports）用實線。
- 函式庫建議：因為前端走 uplot 的 **canvas 高效能**哲學、靜態打包、Svelte 5，推薦 **`force-graph`**
  （Vasco Asturiano，canvas-based、無 React 相依、可處理數千節點），或 `cosmograph`（WebGL，更大規模）。
  不建議 SVG-based 的 cytoscape（節點一多就卡）。

### 3.2 時間軸 + 事件串聯（Causal Timeline）— 新 tab「Timeline+」

直接視覺化「跨 log 因果鏈」。橫軸＝時間（**重用 uplot 的 time scale 以跟既有圖表對齊**），
每個 log/子系統一條 lane，事件是點（顏色＝severity），`temporal_correlation` 邊畫成**跨 lane 的弧線**。

```
                 12:03:14   :15    :16        :48
syslog    ───────●─────────●──────●●──────────●────────►  ● PSU sag / NVMe / OOM / reboot
                  ╲弧線     ╲      ╲╲           ╲
status.log ───────●─────────●──────●───────────●────────►  sensor / nvme / mem / device
                            ╲
app.log   ────────●──────────●─────●──────────────●─────►  psu-monitor / storage / dataplane
          ▲ 紅=critical 橙=error 黃=warning           └ 共享 BrushBar 時間窗
```

- 弧線 = `temporal_correlation`；點一條弧 → 高亮兩端事件並在右側 panel 展開原始 log 行（`source_location`/`line_range`）。
- 與既有 uplot 對齊：用同一個 `timeRange` store，brush 一拉，timeline 跟 metric 圖同步縮放。

### 3.3 Community 視覺化 — 側欄 panel「Diagnostic Domains」

graphify 的 Leiden community = 自動發現的「診斷領域」。列表呈現：community id、成員數、主導 entity_type、
時間跨度；點一列 → 在 §3.1 圖高亮該社群、在 §3.2 timeline 過濾、把 `timeRange` 設成該社群的時間跨度
（於是所有 uplot 圖表跟著重新聚焦）。

```
┌ Diagnostic Domains (8) ─────────────┐
│ ▣ C0  power+storage  6 nodes  12:03:14–12:03:16  ← 點擊：聚焦此事故窗
│ ▣ C1  boot/cron      4 nodes  12:00:01–12:09:02
│ ▣ C2  config         1 node   (etc/edgeips.conf)
│ …                                   │
└─────────────────────────────────────┘
```

### 3.4 Anomaly heatmap — 新 tab 或 Dashboard 區塊

2D 格：x＝時間 bucket、y＝子系統（CPU/mem/sensor/NVMe/PSU/syslog），cell 顏色＝該桶異常密度／最高
severity。資料來自 RDQA 既有 `/anomalies`（已有 `counts_by_type/severity`）按子系統×時間交叉表，
可再用 graphify community label 上色。canvas 繪製（CpuTab 已經這樣做，可複用模式）。

```
            12:00  12:01  12:02  12:03  12:04 …
NVMe        ░      ░      ░      ██     ░          █ critical
PSU         ░      ░      ░      ▓▓     ░          ▓ warning
mem         ░      ░      ░      ██     ▓          ░ none
sensor      ░      ░      ░      ▓█     ░
syslog      ░      ░      ░      ███    ▓
                              ▲ 12:03 整欄爆紅 = 事故時刻一目了然
```

### 3.5 與既有 uplot 的共存（最重要的整合設計）

**不是取代 uplot，而是用共享 `timeRange` store 交叉連結。** 三個新視圖（graph/timeline/heatmap）和既有
uplot metric tabs 並存，靠既有的 `BrushBar` + `timeRange` + URL state 黏起來：

- 在**任何** uplot 圖表 brush 一個時間窗 → graph/timeline/heatmap 自動過濾到該窗。
- 點 graph 的一個 community → `timeRange` 設成其跨度 → **所有** uplot 圖表重新聚焦。
- 點 graph 的一個 sensor 過溫 node → 跳到 `SensorsTab` 並縮放到該 sensor + 該時刻。

這就是「共存」的答案：graphify 提供「**哪裡該看**」（關係/聚類/異常時刻），uplot 提供「**精確看什麼值**」，
雙向跳轉，`timeRange` 是它們共同的語言。

---

## 4. 技術風險評估

| # | 風險 | 嚴重度 | 說明 | 緩解 |
|---|------|--------|------|------|
| R1 | **時區不一致** | 🔴 高 | graphify 把 naive timestamp 假設成 UTC；BSD syslog 無年份（假設今年）。若 device 是 local time 而各 log 時區處理不同，跨 log correlation 會錯位——而 correlation 正是整個價值所在 | 走 Option B：統一用 RDQA 已 anchor 過的 timestamp（year inference + RTC）。短期：device tz 設定化，匯入時統一位移 |
| R2 | **node 爆炸** | 🟠 中 | 每行一個 event node，在數 MB syslog 上會爆。現有 `_MAX_EVENT_NODES=2000` cap 會**靜默丟資料** | cap 觸發時 `log()` 出來丟了多少（待做）；Option B 下 RDQA 已聚合，風險低；UI 做 LOD（把 event 聚成 per-子系統-per-分鐘 super-node，放大才展開） |
| R3 | **temporal correlation 偽陽性** | 🟠 中 | ±5s 會把無關的同時事件連起來；密集 burst 會二次方爆邊 | 已有 per-node(`_MAX_PER_NODE=8`)/全域(`_MAX_CORRELATIONS=5000`)上限 + 僅跨檔；`confidence="INFERRED"` 誠實標註；未來：依子系統調窗、加因果方向先驗 |
| R4 | **schema 耦合（Option B）** | 🟠 中 | graphify ingestion 綁 `ParseResult` schema，版本漂移會壞 | adapter 顯式化 + 加 `schema_version` 欄位；adapter 有 contract test |
| R5 | **瀏覽器圖視覺化效能** | 🟠 中 | 數千 event node 丟 force-graph 會卡 | 選 canvas/WebGL 函式庫（force-graph/cosmograph 而非 SVG cytoscape）；LOD/聚合（見 R2） |
| R6 | **Python/Rust 進程邊界 & 部署** | 🟠 中 | graphify 是 Python，RDQA 是 Rust + 靜態前端（桌面版 Tauri）。出貨要多帶 Python runtime | (a) graphify 當 sidecar；或 (b) 把小而零相依的圖層移植到 Rust（temporal=sliding window；community=Rust Leiden crate）。走 B/C 強烈建議 (b) |
| R7 | **快取顛簸** | 🟡 低 | graphify 依內容 hash 快取；live `/proc` 每次都變 → 快取失效 | archive（不可變 tar）情境無此問題；live 擷取關閉快取 |
| R8 | **PII / 機敏資料外洩** | 🟠 中 | log 含 IP/帳密/序號；graph 產物（graph.json/html）常被 commit/分享。graphify 既有 `_is_sensitive` 只擋**檔名**，不擋**內容** | 匯出前做內容 redaction（IP/MAC/序號/token regex）；新增 `--redact` 選項（待做 G） |
| R9 | **格式覆蓋落差** | 🟡 低 | graphify 的 syslog parser 比 RDQA 淺（未拆 facility 0–23、未支援 RFC5424 structured-data、無 Windows event log/tar.gz） | 短期可接受（triage 取向）；中期走 B 由 RDQA 提供深度，graphify 不重造輪子 |
| R10 | **root-level log 檔 node id 宇宙不一致** | 🟢 極低 | root 層 log 檔的 file-node id 帶父目錄名，與 graphify canonical（裸 stem）有小差異 | 不影響圖正確性（無 dangling edge）；常見情境（log 在子目錄）已一致；如需完全一致可讓 `extract_log` 改用 graphify canonical id 方案 |

### 4.1 風險總評

最致命的是 **R1（時區）**——它直接侵蝕 temporal correlation 這個核心賣點。這也是技術上**最強的
「走 Option B」論據**：與其在 graphify 端重做 RDQA 已經做對的 year inference / RTC anchor，不如直接吃
RDQA 的精確 timestamp。其餘風險都有現成緩解或已在程式碼中設防（caps、INFERRED 標註、tree-sitter gating）。

---

## 附錄：如何在本分支驗證

```bash
# 1) 單元測試（44 個，全綠，不需 tree-sitter）
python -m pytest tests/test_log_analysis.py -q

# 2) 跑 demo，看跨 log 因果鏈
python - <<'PY'
from pathlib import Path
from graphify.detect import detect
from graphify.extract import extract
from graphify.build import build_from_json
root = Path("examples/log-demo").resolve()
code = [Path(p) for p in detect(root)["files"]["code"]]
G = build_from_json(extract(code, cache_root=root), root=root)
tc = [(u,v,d) for u,v,d in G.edges(data=True) if d.get("relation")=="temporal_correlation"]
print(G.number_of_nodes(),"nodes", G.number_of_edges(),"edges,", len(tc),"temporal links")
PY
```
（`extract()` 回傳的 dict 直接含 `nodes`/`edges`，可直接餵 `build_from_json`。）
