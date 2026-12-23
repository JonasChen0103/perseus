# Perseus

[English](README.md) | **繁體中文**

Perseus 是分析 Mirai 家族 Linux 惡意程式的靜態分析工作站。你給它一個樣本，它在隔離的容器裡脫殼和反編譯，讓語言模型透過一小組唯讀工具調查，最後產出一份報告，報告裡的每個指標都和工具實際回傳的內容核對過。

它是為自架的開放權重模型設計的。任何 OpenAI 相容的端點都能用，包括 LM Studio 和 Ollama。

神話裡的 Perseus 只從盾牌上的倒影看梅杜莎。這個工具從不執行樣本，只讀它的反編譯碼。

## 一次分析的過程

1. 前處理。辨識檔案是不是 ELF，檢查有沒有加殼並脫殼。支援 UPX，包含 header 被改過、讓 `upx -d` 失效的版本。
2. 反編譯。Ghidra 以 headless 模式分析樣本，匯出函式、字串、交互參照和記憶體映像。
3. 調查。模型依照分析手冊決定要呼叫哪些工具：抽取設定表、列出寫死的位址、反編譯函式、讀位元組、測試解碼金鑰、測試偵測規則。
4. 驗證。模型交出結構化的報告。數值必須逐字出現在同一次分析的工具輸出中才會被接受；YARA 規則必須能編譯、命中樣本，而且不命中約 400 個乾淨的執行檔。被退回的報告會連同沒有依據的項目清單交還模型修正。
5. 報告。網頁顯示步驟紀錄、每一步背後的證據和報告，每個項目都標示已驗證或未驗證。

模型沒有完成時，網頁會改顯示確定性抽取工具單獨找到的結果，並註明沒有經過模型判讀。

## 設計

### 指標必須出自工具輸出

語言模型寫得出看起來合理、實際上不在樣本裡的 C2 位址。Perseus 只接受工具回傳過的指標，所以報告裡的每個值都確定存在於樣本中。

### 能確定的先用確定的方法

原版 Mirai 和多數分支把設定存在一張用單一位元組 XOR 混淆的表裡。Perseus 對記憶體映像做暴力搜尋解出這張表，過程不需要模型。模型負責需要判斷的部分：C2 不在表裡的變種、多個位址中哪一個才是 bot 連線的對象，以及解釋結果。

### 只做一個家族

[`skills/mirai`](skills/mirai) 裡的分析手冊寫的是分析師處理 Mirai 的步驟。範圍收窄之後，中型的開放權重模型才做得來。要支援新的家族，就照同樣的 Agent Skills 格式再寫一份手冊。

### 樣本受到限制

所有會碰到樣本位元組的程式都跑在沒有網路的容器裡。模型、網頁和下載程式只會處理由樣本衍生的文字，或是下載時原封不動的加密壓縮檔。

## 架構

```
app 容器（有網路）                          worker 容器（沒有網路）
執行迴圈、網頁、模型用戶端   ── Unix ──▶    脫殼、Ghidra、讀位元組、
只看得到文字                   socket       解碼、YARA；樣本存放在這裡
```

| 路徑 | 用途 |
|---|---|
| `perseus/worker.py` | worker 裡的工具伺服器，唯一會讀樣本位元組的程式 |
| `perseus/intake.py` | ELF 辨識、UPX 脫殼、修復被改過的 UPX header |
| `perseus/mirai.py` | 確定性的設定表抽取（單一位元組 XOR 暴力搜尋） |
| `ghidra_scripts/DumpProgram.java` | Ghidra headless 匯出腳本 |
| `perseus/agent.py`、`tools.py`、`llm.py` | 執行迴圈、工具定義、OpenAI 相容的模型用戶端 |
| `perseus/verify.py` | 報告驗證 |
| `perseus/pipeline.py` | 從樣本到報告的一次分析，過程寫成事件紀錄 |
| `perseus/web.py`、`viewer.html` | 網頁後端（只用標準函式庫）和單頁網頁 |
| `perseus/fetch.py`、`census.py` | MalwareBazaar 下載，以及只跑確定性階段的批次普查 |
| `skills/mirai/` | 分析手冊和原版 Mirai 對照 |
| `tests/fixture/` | 產生無害測試檔的程式，測試檔只模仿 Mirai 的設定結構 |

每次分析記錄在 `runs/<id>/events.jsonl`。網頁可以即時跟著顯示，也可以事後重播。事件只帶資料和代碼，不帶顯示用的文字，所以同一次分析可以用任一種語言顯示。

## 需求

- Docker Desktop，或 Docker Engine 加 Compose v2
- 支援 tool calling 的 OpenAI 相容 chat completions 端點，模型載入時的 context 長度至少 32,768 tokens。用預設設定時，實際分析中單次請求最多用到約 25,000 tokens。
- 映像檔約需 4 GB 磁碟空間。第一次建置會下載 Ghidra。

## 快速開始

```bash
git clone https://github.com/JonasChen0103/perseus.git
cd perseus
cp .env.example .env          # 設定模型端點，見「設定」
docker compose up -d --build
```

在 Linux 上，第一次啟動前要先建立存放分析紀錄的目錄並交給 app 的使用者。否則 Docker 會用 root 建立它，以 uid 10001 執行的 app 就寫不進去。Windows 和 macOS 的 Docker Desktop 不需要這一步。

```bash
mkdir -p runs && sudo chown 10001:10001 runs
```

打開 <http://127.0.0.1:8765>。

不想用真的惡意程式測試時，可以建立測試樣本。它們只複製 Mirai 設定表和帳密清單的結構，沒有任何網路或攻擊程式碼：

```bash
docker build -f docker/fixture.Dockerfile -t perseus-fixture .
docker run --rm -v perseus_inbox:/out perseus-fixture
```

然後在網頁選 `fixture-arm-upx-tampered`。

## 設定

設定寫在 `.env`，這個檔案不會進 git。

| 變數 | 意義 |
|---|---|
| `PERSEUS_BASE_URL` | 端點的 base URL，例如同一台機器上的 LM Studio 是 `http://host.docker.internal:1234/v1` |
| `PERSEUS_API_KEY` | 端點需要的金鑰或 token |
| `PERSEUS_MODEL` | 端點列出的模型名稱 |
| `ABUSE_CH_AUTH_KEY` | 選填。到 <https://auth.abuse.ch/> 免費取得，用 SHA256 下載樣本時需要 |
| `PERSEUS_MAX_STEPS` | 每次分析模型最多回合數，預設 30 |
| `PERSEUS_CONTEXT_CHARS` | 對話超過多少字元就開始裁掉舊的工具輸出，預設 60000。工具定義和分析手冊會另外佔用空間，所以預設值需要約 32k tokens 的 context 長度。context 較小時請調低 |
| `PERSEUS_MAX_TOKENS` | 每回合的輸出上限。不設定就用端點的預設值 |
| `PERSEUS_TEMPERATURE` | 預設 0.2 |
| `PERSEUS_EXTRA_BODY` | 額外的請求欄位，JSON 格式，用於各家特有的選項 |
| `PERSEUS_ECHO_REASONING` | 設成 `0` 就不把 `reasoning_content` 傳回去。有些思考模式的 API 要求傳回，所以預設開啟 |
| `PERSEUS_SESSION_HEADER` | 每段對話要帶的標頭名稱，用於依 session 路由的閘道 |

改完 `.env` 後執行 `docker compose up -d`。

## 使用方式

**網頁。** 首頁列出隔離區裡的樣本和過去的分析。點一個樣本開始分析，或貼上 SHA256 先從 MalwareBazaar 下載。點一筆過去的分析可以重播。介面隨時可以在繁體中文和英文之間切換。模型用哪種語言寫報告，要在分析開始前選定。

**命令列。**

```bash
# 端到端自我測試，用照稿演出的假模型：worker、Ghidra、工具、驗證
docker compose exec app python3 -m perseus.selftest

# 跑一次分析；第二個參數是報告語言，zh 或 en
docker compose exec app python3 -m perseus.pipeline fixture-x64 zh

# 普查：某個家族的近期樣本，只跑確定性階段，表格寫到 runs/
docker compose exec app python3 -m perseus.census Mirai 30

# 直接呼叫 worker 的工具
docker compose exec worker python3 -m perseus.client extract_config '{"sha256":"<sha256>"}'
docker compose exec worker python3 -m perseus.client isolation
```

在 Windows 的 Git Bash 裡，先執行 `export MSYS_NO_PATHCONV=1`，以 `/` 開頭的路徑才不會被改寫。

## 模型能呼叫的工具

全部都是唯讀的。

| 工具 | 回傳 |
|---|---|
| `sample_info` | 處理器、殼、大小、記憶體配置 |
| `extract_config` | XOR 金鑰、解出的設定表、帳密字串、填表的函式；失敗時回傳原因 |
| `network_indicators` | 明文位址，以及寫成常數的 IPv4 位址，各附上使用它的函式 |
| `search_code` | 含有指定字串的反編譯碼 |
| `list_functions` | 函式清單，可依大小、呼叫者、XOR 迴圈、重複呼叫同一函式排序 |
| `decompile` | 單一函式的反編譯碼 |
| `strings`、`xrefs` | 字串和交互參照 |
| `read_bytes` | 指定位址的十六進位內容 |
| `try_decode` | 用模型提出的金鑰對一段位元組做 XOR 解碼的結果 |
| `check_rule` | YARA 規則的編譯結果，以及比對樣本和乾淨執行檔的結果 |
| `submit_report` | 結構化報告的驗證結果 |

## 安全模型

Perseus 只做靜態分析，沒有任何程式會執行樣本。

worker 容器的執行條件：

- 沒有網路（`network_mode: none`）
- 非 root、移除所有 capabilities、`no-new-privileges`
- 根檔案系統唯讀，不掛載任何主機目錄
- 工作目錄是 `noexec`。樣本只有在 Ghidra 匯入期間才以明文存在於這裡
- 樣本存放時經過 XOR 遮罩，硬碟上沒有可以直接執行的惡意程式

worker 會從內部檢查這些條件，任何一項不成立就拒絕收樣本和分析。檢查結果顯示在網頁首頁，也可以用 `python3 -m perseus.client isolation` 查看。

有網路的那一側：下載程式把加密的壓縮檔原樣存下，不會打開它。模型只有唯讀工具，它的輸出不會被當成程式執行。網頁只聽 `127.0.0.1`，拒絕 `Host` 標頭不符的請求，所有來自樣本的內容都以純文字顯示。

這套設計不涵蓋：

- 核心或容器執行環境的逃逸。容器不是虛擬機等級的隔離。分析一般 IoT 惡意程式以外、來源不明或有針對性的樣本時，請把整套系統放進專用的虛擬機。
- 動態分析。不要把這套環境改去執行樣本。
- 對模型供應商的保密。反編譯碼和字串會送到你設定的端點。不能離開內部網路的樣本，請用自架的模型。

## 現況與限制

以 MalwareBazaar 上偵測名稱為 Mirai 的 30 個近期樣本實測，涵蓋 ARM、MIPS、x86、x86-64、PowerPC、SPARC、SuperH 和 m68k：

- 30 個全部通過辨識和反編譯。沒有任何一個加殼，所以 UPX 的處理目前只在測試樣本上驗證過。
- 7 個有 XOR 加密的設定表，確定性抽取工具都解得出來。它們是同一個變種編給七種處理器的版本，設定表裡沒有 C2 位址。
- 23 個的字串沒有加密。這類樣本沒有表可解，模型要從明文字串和寫死的位址著手。

已知限制：

- 只能自動解單一位元組 XOR 的設定表。使用多位元組金鑰、RC4 或 ChaCha20 的變種，只會回報觀察到的演算法，不會解密。
- 只處理 ELF，殼只處理 UPX。
- 驗證能證明一個值存在於樣本中，不能證明模型賦予它的角色，例如兩個位址中哪個是 C2、哪個是誘餌。角色的判斷是模型對程式碼的解讀，請對照它引用的函式自行確認。
- 結果取決於模型。分析手冊給每次分析的預算是約 12 次工具呼叫。

## 使用責任

這是防禦研究和教學用的工具，不附帶任何惡意程式。請自行確保樣本的取得合法，並依照所屬單位和網路的規定處理。報告裡的指標描述的是被分析的那個樣本，可能已經過時，也可能和無關的主機共用，採取行動前請先確認。

## 第三方軟體

容器映像檔在建置時會安裝 Ghidra（Apache-2.0）、UPX（GPL-2.0-or-later）、7-Zip（LGPL）、YARA（BSD-3-Clause）和 OpenAI Python SDK（Apache-2.0）。這個 repo 不散布其中任何一項。樣本依 [MalwareBazaar](https://bazaar.abuse.ch/) 的使用條款取得。

檢視器用的字體（Chakra Petch 和 JetBrains Mono，皆為 SIL Open Font License 1.1）同樣在建置時下載，由 app 自己提供，所以頁面開著的時候不會向外連線載入任何東西。

## 背景

Perseus 起源於 AIS3 2026 的一個專題，原本想用固定的多階段流程逆向任意惡意程式。評審的意見是範圍太大，所以這個版本只做一個家族，並把「用模型檢查模型」改成「和工具輸出核對」。

## 授權

[MIT](LICENSE)
