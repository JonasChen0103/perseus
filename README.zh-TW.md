<p align="center">
  <img src="docs/banner.png" alt="Perseus：把 Mirai 樣本交給語言模型分析，報告裡的指標都要在樣本裡查得到" width="100%">
</p>

<p align="center"><a href="README.md">English</a> | <strong>繁體中文</strong></p>

Perseus 是針對 Mirai 家族 Linux 惡意程式的靜態分析工作站。給它一個樣本，它會在隔離的容器裡脫殼、反編譯，再讓語言模型透過一小組唯讀工具調查，最後產出一份報告，報告裡的每個指標都和工具實際回傳的內容核對過。

它是為自架的開放權重模型設計的，任何 OpenAI 相容的端點都能用，包括 LM Studio 和 Ollama。

名稱取自希臘神話：Perseus 只從盾牌上的倒影看梅杜莎，這個工具也從不執行樣本，只讀它的反編譯碼。

<p align="center">
  <img src="docs/screenshots/report.zh-TW.png" alt="一次完成的分析：模型走過的步驟、報告的驗證結果，以及報告本身" width="100%">
</p>

## 畫面截圖

截圖裡分析的是[快速開始](#快速開始)提到的無害測試樣本。

**首頁**：隔離區裡的樣本，每個樣本附一條位元組指紋，另外有過去的分析，以及分析容器的隔離檢查。

<p align="center">
  <img src="docs/screenshots/home.zh-TW.png" alt="首頁：樣本清單、過去的分析和隔離檢查" width="100%">
</p>

**分析過程**：左邊是模型走的每一步和理由，中間是選中那一步工具實際回傳的內容，這裡是填設定表的函式的反編譯碼，上方那一條是樣本的位元組分佈，模型讀過的位置都有標記。

<p align="center">
  <img src="docs/screenshots/analysis.zh-TW.png" alt="分析過程：證據欄顯示反編譯出來的函式" width="100%">
</p>

**報告**：每個指標旁邊都標明它有沒有出現在工具回傳的內容裡，中間那一欄列出這份報告的每一項檢查。

<p align="center">
  <img src="docs/screenshots/report.zh-TW.png" alt="報告欄：每個指標旁邊的驗證標記" width="100%">
</p>

## 一次分析的過程

1. 前處理：辨識檔案是不是 ELF，檢查有沒有加殼並脫殼。支援 UPX，包含 header 被改過、讓 `upx -d` 失效的版本。
2. 反編譯：Ghidra 以 headless 模式分析樣本，匯出函式、字串、交互參照和記憶體映像。
3. 調查：模型依照分析手冊決定要呼叫哪些工具，例如抽取設定表、列出寫死的位址、反編譯函式、讀位元組、測試解碼金鑰、測試偵測規則。
4. 驗證：模型交出結構化的報告後，每個數值必須完整、逐字出現在同一次分析中工具所顯示的樣本內容裡才會被接受；YARA 規則則必須能編譯、命中樣本，而且在時限內掃完約 400 個乾淨的執行檔都沒有命中。沒通過的報告會連同缺乏依據的項目清單退回給模型修正。
5. 報告：網頁介面顯示步驟紀錄、每一步背後的證據和報告本身，每個項目都標示已驗證或未驗證。

如果模型沒有完成，或是模型階段因為其他原因失敗（端點斷線、模型送出無法使用的內容），網頁介面會改為顯示確定性抽取工具單獨找到的結果，並註明沒有經過模型判讀。

## 設計

### 指標必須出自工具輸出

語言模型寫得出看起來合理、實際上卻不在樣本裡的 C2 位址。Perseus 只接受工具回傳過的指標，因此報告裡的每個值都確定存在於樣本中。

能當作依據的只有樣本本身的內容，而且是從每個結果裡逐欄挑出來的：解出的設定、字串、反編譯碼、讀取位元組時碰到的字串，以及用樣本自己的金鑰在設定表一帶解出的內容。工具自己加上去的東西都不算，包括欄位名稱、筆數、偏移量、錯誤訊息和規則測試的結論，因為這些可以被用來原樣複述模型自己送出的內容。

每一段內容從哪裡開始、到哪裡結束，同樣不是模型能決定的。讀位元組或解碼時，不管要求的範圍是哪一段，工具都會把碰到的每個字串從頭到尾完整回傳，反編譯碼則以整行為單位；從 `evil.example.org` 的中間開始讀，工具顯示的仍然是 `evil.example.org`，所以切不出 `example.org`。沒辦法完整回傳的字串會整個略過，不會只給一截：超出讀取範圍 1024 個位元組還沒結束的字串是這樣，從一個記憶體區段延續到下一個區段的字串也是這樣。

解碼的結果要同時符合兩個條件才算依據：金鑰和確定性抽取工具替這個樣本找到的金鑰相同，而且讀取的位元組離抽取工具列出的某一筆設定或帳密字串不超過 2048 個位元組。模型自選的金鑰可以把存放的位元組變成樣本裡沒有的文字；正確的金鑰拿去解程式碼或其他資料，也會湊巧解出一些很短的字串。不符合條件的解碼結果只會顯示給模型看，不會列入依據。

比對時要求完整的詞，所以網域的一部分不會被當成那個網域；值也必須完整落在同一段內容裡，工具分開顯示的兩個值不能拼成一個更長的值。位址必須是單純的 IPv4 位址或主機名稱，埠號必須出自設定表或反編譯碼；寫在摘要或其他自由文字欄位裡的 IPv4 位址也會照樣核對，攻擊方式的名稱和 YARA 規則的內文都算在內。完全沒有可驗證項目的報告會被退回，不會算成通過驗證；把同一個位址和埠號同時列在兩種角色底下的報告也會被退回，例如既是 C2 又是誘餌，哪一個才對是模型的判讀，但兩個都寫了這件事從報告本身就看得出來。

反編譯器自己寫進 C 程式碼的名稱和關鍵字，例如 `FUN_00401276`、`local_18`、`undefined4`，屬於反編譯碼的一部分，當成字串也會通過，但它們並不是關於樣本的發現。

### 能確定的部分不交給模型

原版 Mirai 和多數分支都把設定存在一張以單一位元組 XOR 混淆的表裡，Perseus 直接對記憶體映像做暴力搜尋就能解出這張表，過程不需要模型。模型負責需要判斷的部分，包括 C2 不在表裡的變種、多個位址中哪一個才是 bot 連線的對象，以及解釋分析結果。

### 只做一個家族

[`skills/mirai`](skills/mirai) 裡的分析手冊，寫的是分析師處理 Mirai 的步驟。範圍收窄之後，中型的開放權重模型才做得來；要支援新的家族，就照同樣的 Agent Skills 格式再寫一份手冊。

### 樣本隔離

所有會碰到樣本位元組的程式都跑在沒有網路的容器裡，模型、網頁介面和下載程式只會處理由樣本衍生的文字，或是下載時原封不動的加密壓縮檔。

## 架構

```
app 容器（有網路）                          worker 容器（沒有網路）
執行迴圈、網頁、模型用戶端   ── Unix ──▶    脫殼、Ghidra、讀位元組、
只看得到文字                   socket       解碼、YARA；樣本存放在這裡
```

| 路徑 | 用途 |
|---|---|
| `perseus/worker/` | worker 這一側，唯一會讀樣本位元組的程式，一個模組負責一件事： |
| `perseus/worker/server.py`、`tools.py` | worker 裡的 socket 伺服器，以及每個工具各一個處理函式 |
| `perseus/worker/storage.py`、`isolation.py` | 樣本存放時的格式，以及隔離條件的檢查 |
| `perseus/worker/intake.py` | 從隔離區接收樣本：ELF 辨識、UPX 脫殼、修復被改過的 UPX header |
| `perseus/worker/ghidra.py`、`dump.py` | 執行 Ghidra headless，以及工具讀取的分析結果 |
| `perseus/worker/mirai.py` | 確定性的設定表抽取（單一位元組 XOR 暴力搜尋） |
| `perseus/worker/indicators.py`、`rules.py` | 設定表以外的位址，以及 YARA 規則的測試 |
| `ghidra_scripts/DumpProgram.java` | Ghidra headless 匯出腳本 |
| `perseus/agent.py`、`tools.py`、`llm.py` | 執行迴圈、工具定義、OpenAI 相容的模型用戶端 |
| `perseus/verify.py` | 報告驗證 |
| `perseus/stix.py` | 把完成的分析匯出成 STIX 2.1 |
| `perseus/attack.json` | MITRE ATT&CK 的技術編號和名稱，用來核對報告引用的編號 |
| `perseus/pipeline.py`、`events.py` | 從樣本到報告的一次分析，以及記錄過程的事件紀錄 |
| `perseus/web.py` | 網頁後端，只用標準函式庫 |
| `perseus/static/` | 單頁的網頁介面：`index.html`、`viewer.css`，以及 `js/` 底下的 ES 模組，每個畫面區塊和每項職責各一個，不需要建置步驟 |
| `perseus/fetch.py`、`census.py` | MalwareBazaar 下載，以及只跑確定性階段的批次普查 |
| `perseus/client.py` | 連到 worker socket 的用戶端，也可以當指令用，手動呼叫一個工具 |
| `skills/mirai/` | 分析手冊和原版 Mirai 對照 |
| `tests/worker/`、`tests/app/`、`tests/viewer/` | 兩側各自的測試和網頁介面的測試，見[測試](#測試) |
| `tests/fixture/` | 產生無害測試檔的程式，測試檔只模仿 Mirai 的設定結構 |

兩個映像檔各自只帶自己那一側的程式：worker 映像檔帶 `perseus/worker/`，app 映像檔帶 `perseus/` 底下其餘的部分。

每次分析都記錄在 `runs/<id>/events.jsonl`，一行一個 JSON 物件，網頁介面可以即時跟著顯示，也可以事後重播。事件只帶資料和代碼，不帶顯示用的文字，所以同一次分析可以用任一種語言呈現。

## 需求

- Docker Desktop，或 Docker Engine 加上 Compose v2
- 支援 tool calling 的 OpenAI 相容 chat completions 端點，模型載入時的 context 長度至少要 32,768 tokens（以預設設定實測，單次請求最多用到約 25,000 tokens）
- 約 4 GB 的磁碟空間放映像檔，第一次建置會下載 Ghidra

## 快速開始

```bash
git clone https://github.com/JonasChen0103/perseus.git
cd perseus
cp .env.example .env          # 設定模型端點，見「設定」
docker compose up -d --build
```

在 Linux 上，第一次啟動前要先建立存放分析紀錄的目錄，並把擁有者設成 app 的使用者，否則 Docker 會以 root 建立這個目錄，以 uid 10001 執行的 app 就寫不進去。Windows 和 macOS 的 Docker Desktop 不需要這一步。

```bash
mkdir -p runs && sudo chown 10001:10001 runs
```

接著打開 <http://127.0.0.1:8765>。

不想用真的惡意程式測試時，可以先建立測試樣本。這些樣本只複製 Mirai 設定表和帳密清單的結構，不含任何網路或攻擊程式碼：

```bash
docker build -f docker/fixture.Dockerfile -t perseus-fixture .
docker run --rm -v perseus_inbox:/out perseus-fixture
```

建好之後，在網頁介面選 `fixture-arm-upx-tampered`。

## 設定

設定寫在 `.env`，這個檔案不會進 git。

| 變數 | 意義 |
|---|---|
| `PERSEUS_BASE_URL` | 端點的 base URL，例如同一台機器上的 LM Studio 是 `http://host.docker.internal:1234/v1` |
| `PERSEUS_API_KEY` | 端點的金鑰或 token，端點不需要就留空 |
| `PERSEUS_MODEL` | 模型名稱，寫法要和端點列出的一致 |
| `PERSEUS_MODEL_LABEL` | 選填，網頁上顯示的模型名稱，過去用同一個模型跑的分析也會一起改；不設定就顯示 `PERSEUS_MODEL`。送給端點的和 `runs/` 紀錄裡的都還是真正的名稱 |
| `PERSEUS_ENDPOINT_LABEL` | 選填，網頁上「位於」後面顯示的名稱，過去在同一個主機上跑的分析也會一起改；不設定就顯示 `PERSEUS_BASE_URL` 的主機名稱。連線仍然使用 `PERSEUS_BASE_URL`，`runs/` 紀錄和錯誤訊息裡的也還是真正的主機名稱 |
| `ABUSE_CH_AUTH_KEY` | 選填，用 SHA256 下載樣本時才需要，可到 <https://auth.abuse.ch/> 免費申請 |
| `PERSEUS_MAX_STEPS` | 每次分析中模型最多能進行的回合數，預設 30；工具呼叫累計到回合數上限的三倍時，分析也會結束 |
| `PERSEUS_CONTEXT_CHARS` | 對話累積到多少字元後開始裁掉舊的工具輸出，預設 60000。工具定義和分析手冊另外佔用空間，所以預設值需要約 32k tokens 的 context 長度，context 較小時請調低 |
| `PERSEUS_MAX_TOKENS` | 每回合的輸出上限，不設定就沿用端點的預設值 |
| `PERSEUS_TEMPERATURE` | 預設 0.2 |
| `PERSEUS_EXTRA_BODY` | 額外的請求欄位（JSON 格式），用來設定各家端點特有的選項 |
| `PERSEUS_ECHO_REASONING` | 設成 `0` 就不把 `reasoning_content` 傳回去；有些思考模式的 API 要求傳回，所以預設開啟 |
| `PERSEUS_SESSION_HEADER` | 每段對話要帶的標頭名稱，供依 session 路由的閘道使用 |

改完 `.env` 後，執行 `docker compose up -d` 套用。

## 使用方式

**網頁介面**：首頁列出隔離區裡的樣本和過去的分析。點一個樣本就開始分析，也可以貼上 SHA256，先從 MalwareBazaar 下載再分析；點一筆過去的分析則會重播，重播時可以暫停、從頭再播，速度有 1、4、16 倍三種。介面隨時可以在繁體中文和英文之間切換，報告要用哪種語言寫，則要在分析開始前選定；之後切換介面語言不會翻譯模型寫的內容，報告上會註明。

**分析自己手上的樣本**：把樣本包成密碼為 `infected` 的 zip，裡面只放那一個檔案，再複製進隔離區。它會出現在首頁的樣本清單裡，點一下就開始分析。從別處取得的樣本如果本來就是這種 zip，直接複製即可：

```bash
7z a -tzip -pinfected sample.zip <樣本檔>
docker compose cp sample.zip app:/inbox/
```

**命令列**：

```bash
# 跑一次分析；第二個參數是報告語言，zh 或 en
docker compose exec app python3 -m perseus.pipeline fixture-x64 zh

# 普查：某個家族的近期樣本，只跑確定性階段，表格寫到 runs/
docker compose exec app python3 -m perseus.census Mirai 30

# 把完成的分析匯出成 STIX 2.1
docker compose exec -T app python3 -m perseus.stix <run id> > report.stix.json

# 直接呼叫 worker 的工具；用戶端屬於 app 這一側，所以從 app 容器執行
docker compose exec app python3 -m perseus.client extract_config '{"sha256":"<sha256>"}'
docker compose exec app python3 -m perseus.client isolation
```

在 Windows 的 Git Bash 裡要先執行 `export MSYS_NO_PATHCONV=1`，以 `/` 開頭的路徑才不會被改寫。

## 測試

測試用 pytest 執行，依需要的環境分成三種，每一種各有一道指令：

```bash
# 只需要 Python 的測試：在 checkout 下來的目錄裡執行，套件和 app 映像檔用的一樣
python -m pip install --no-deps -r docker/requirements.txt
python -m pytest

# worker 這一側：存放格式、隔離檢查、前處理的上限、規則和 Ghidra 的時限
# 以及系統呼叫的命名；需要 worker 裡的工具，所以在 worker 容器裡執行，大約三分鐘
docker compose exec worker python3 -m pytest tests/worker

# app 這一側，加上端到端測試，用照稿演出的假模型：worker、Ghidra、工具、驗證
# 需要兩個容器都在執行，隔離區裡也要有快速開始建立的測試樣本
docker compose exec app python3 -m pytest tests/app
```

需要 worker 工具的測試標記為 `worker`，需要兩個容器的標記為 `e2e`，`pyproject.toml` 預設不選這兩種，兩個映像檔則各自設了 `PYTEST_ADDOPTS`，在容器裡會把屬於那一側的這種測試連同只需要 Python 的測試一起執行。最後一道指令加上 `-k fixture-x64`，端到端測試就只跑一個測試樣本，不加則五個都跑。

沒有任何測試會呼叫模型，端到端測試用照稿演出的假模型代替。測試產生的事件紀錄寫在暫存資料夾，不會進 `runs/`，無害的測試樣本則和在網頁介面點選的樣本一樣，會存進 worker 的快取並在那裡分析。

網頁介面另有自己的測試，只需要 Chrome 或 Chromium：它用測試樣本的兩筆分析紀錄提供網頁介面，在無頭瀏覽器裡實際操作頁面，再把每個區塊顯示的內容和 `tests/viewer/expected/` 裡的紀錄比對，找不到瀏覽器時會略過。網頁介面做了預期中的修改之後，更新這些紀錄的方法寫在 `tests/viewer/README.md`。

```bash
python -m pytest tests/viewer
```

Python 程式碼用 ruff 檢查和排版，版本寫在 `pyproject.toml`，網頁介面的檔案用 Prettier 排版（`.prettierrc.json`）。CI 會執行這兩項、上面三道指令的第一道，以及網頁介面的測試。

## 報告格式與匯出

畫面上的報告是 Perseus 自訂的版面，內容依「驗證得了什麼」來安排：家族和把握程度、摘要、網路指標、設定的加密方式、帳密字串、攻擊方式、ATT&CK 技術、和原版 Mirai 的差異，以及 YARA 規則，每個項目都附驗證標記。其中有兩個部分採用公開標準。

模型會把分析結果對應到 MITRE ATT&CK Enterprise 的技術。Perseus 會拿每個編號和 MITRE 公布的清單（20.2 版）核對，畫面上顯示的也是 MITRE 的正式名稱；至於這項技術是否符合樣本的行為，和位址的角色一樣，屬於模型的判讀。

報告欄右上角的「匯出 STIX 2.1」會把這次分析輸出成 STIX 2.1 bundle，內容包括帶 SHA-256 的檔案物件、惡意程式物件、每個通過驗證的 C2 和回報位址各一個指標、作為指標的 YARA 規則、每項技術各一個 attack pattern、記錄帳密字串的 note、它們之間的關聯，以及把全部串起來的 report 物件。只有通過驗證的項目會被匯出，誘餌位址不會。測試樣本和真實樣本的匯出結果都通過 OASIS `stix2-validator` 的嚴格模式檢查，也能被 `stix2` 函式庫讀入。

旁邊的「列印 / PDF」會開啟瀏覽器的列印對話框，把報告排成適合紙本的版面：最上面是樣本名稱、SHA-256、使用的模型和分析編號，接著是帶驗證標記的報告，在對話框裡選「另存為 PDF」就能得到檔案。

## 模型能呼叫的工具

以下工具全部都是唯讀的。

| 工具 | 回傳 |
|---|---|
| `sample_info` | 處理器、加殼情形、大小、記憶體配置 |
| `extract_config` | XOR 金鑰、解出的設定表（字串、位址，以及單獨存放在表裡的埠號）、帳密字串、填表的函式；失敗時回傳原因 |
| `network_indicators` | 明文位址，以及寫成常數的 IPv4 位址，各附上使用它的函式 |
| `search_code` | 含有指定字串的反編譯碼 |
| `list_functions` | 函式清單，可依大小、呼叫者、XOR 迴圈、重複呼叫同一函式排序；只做一個系統呼叫的小函式會標上那個呼叫的名稱 |
| `decompile` | 單一函式的反編譯碼，並列出它呼叫的函式裡，確定只做一個系統呼叫的那些各是哪個呼叫（`known_calls`），透過函式指標表的呼叫也算 |
| `strings`、`xrefs` | 字串和交互參照 |
| `read_bytes` | 指定位址的十六進位內容，以及這些位元組所屬的字串 |
| `try_decode` | 用模型提出的金鑰（1 到 4 個位元組）對一段位元組做 XOR 解碼的結果，金鑰和 `extract_config` 找到的相同、位置又在它找到的設定表附近時才算依據 |
| `check_rule` | YARA 規則的編譯結果，以及在時限內比對樣本和乾淨執行檔的結果 |
| `submit_report` | 結構化報告的驗證結果 |

## 安全模型

Perseus 只做靜態分析，沒有任何程式會執行樣本。

worker 容器的執行條件如下：

- 沒有網路（`network_mode: none`）
- 以非 root 身分執行，移除所有 capabilities，並設定 `no-new-privileges`
- 根檔案系統唯讀，不掛載任何主機目錄
- 工作目錄設為 `noexec`，樣本只有在脫殼和 Ghidra 匯入期間才會以明文存在於這裡；Ghidra 的暫存檔也放在這裡，分析結束時一併清除，Ghidra 因為逾時或呼叫端中途離開而被中止時也一樣
- 樣本和記憶體映像存放時都經過 XOR 遮罩，每個檔案前面再加上固定的檔頭，所以不管樣本的內容是什麼，硬碟上都不會有以可執行檔開頭的檔案

worker 會從內部檢查這些條件，只要有一項不成立，就拒絕接收和分析樣本。檢查結果會顯示在網頁介面的首頁，也可以用 `python3 -m perseus.client isolation` 查看。

自備的樣本請包成密碼為 `infected` 的 zip 再放進隔離區，也就是 MalwareBazaar 提供樣本的形式。worker 也接受未壓縮的 ELF 檔，因為測試樣本就是這樣放進去的，但真實樣本這樣放，就會以可執行的形式留在隔離區的 volume 上，有網路的 app 容器也掛載了這個 volume，上面說的遮罩並不涵蓋它。隔離檢查會列出這類檔案，放在隔離區的子目錄裡或是有連結指向它的也算，檔名以 `fixture-` 開頭的除外；隔離區裡如果有 worker 讀不到的檔案或目錄，同一項檢查也不會通過，因為那裡沒辦法檢查，指向目錄的連結也一樣，檢查不會跟進去，連結後面的內容算成沒檢查到，首頁會標明是這兩種情況中的哪一種。這一項只是提醒，不會讓分析停下來；檢查 worker 自己存放樣本的地方的那一項則會讓分析停下來，那裡有沒辦法檢查的東西時也一樣。

在有網路的那一側，下載程式把加密的壓縮檔原樣存下，不會打開它；用 SHA256 指定的樣本，之後由 worker 在前處理時核對壓縮檔裡的檔案是不是那個雜湊，不是就拒收。隔離區裡檔名是 `<sha256>.zip` 的壓縮檔都照同樣的方式核對，不管它是怎麼放進去的，也不管是用雜湊指定還是從樣本清單點選。被拒收的壓縮檔不會被刪除，它會以當初指定的雜湊為檔名留在隔離區，之後每次都會被拒收，同一個雜湊也要等你手動移除這個檔案之後才能重新下載：

```bash
docker compose exec app rm -f /inbox/<sha256>.zip
```

模型只有唯讀工具，輸出也不會被當成程式執行；網頁介面只監聽 `127.0.0.1`，會拒絕 `Host` 標頭不符的請求，也會拒絕瀏覽器標示為來自其他網站的 API 請求，所有來自樣本的內容都以純文字顯示，Content-Security-Policy 只允許載入伺服器自己的腳本和樣式檔，頁面不會執行任何內嵌的腳本。

映像檔的基底映像都以 digest 固定，建立測試樣本的那個映像檔也一樣，Python 套件固定在確切的版本，但沒有附雜湊，兩個字體套件同樣固定版本，安裝時不執行套件自帶的腳本。

這套設計不涵蓋以下情況：

- 核心或容器執行環境的逃逸：容器的隔離強度不如虛擬機，如果要分析一般 IoT 惡意程式以外、來源不明或有針對性的樣本，請把整套系統放進專用的虛擬機
- 動態分析：請不要把這套環境改去執行樣本
- 對模型供應商的保密：反編譯碼和字串會送到你設定的端點，不能離開內部網路的樣本請用自架的模型
- 可重現的 worker 映像檔：用 apt 安裝的套件（Ghidra、UPX、7-Zip、YARA、pytest）沒有固定版本，裝到的是建置那一層當天 Kali 滾動式套件庫裡的版本，測試樣本映像檔裡的編譯器同樣沒有固定版本

## 現況與限制

以下是用 MalwareBazaar 上偵測名稱為 Mirai 的 30 個近期樣本實測的結果，涵蓋 ARM、MIPS、x86、x86-64、PowerPC、SPARC、SuperH 和 m68k：

- 30 個全部通過辨識和反編譯，其中沒有任何一個加殼，所以 UPX 的處理目前只在測試樣本上驗證過
- 7 個有 XOR 加密的設定表，確定性抽取工具全部解得出來；它們是同一個變種編給七種處理器的版本，設定表裡沒有 C2 位址
- 23 個的字串沒有加密，這類樣本沒有表可解，模型要從明文字串和寫死的位址著手

已知限制：

- 只能自動解開單一位元組 XOR 的設定表；使用多位元組金鑰、RC4 或 ChaCha20 的變種，只會回報觀察到的演算法，不會解密，模型自己解出的字串只要用的不是抽取工具找到的那把金鑰，或是解的位置不在它找到的設定表附近，也不會被報告採用
- 設定表前後 2048 個位元組以內的解碼結果，不管解的是什麼位元組都算依據；那一帶不屬於任何一筆設定的位元組，仍可能湊巧解出兩個字元的字串，報告引用這樣的字串也會通過
- XOR 金鑰本身是可列印字元時（原版 Mirai 的 0x22 就是雙引號），這個字元存放時會變成 0，而 0 同時也是字串的結尾，所以含有這個字元的字串解出來可能分成幾段，其中一段會被當成一個獨立的值；抽取工具在有程式碼參照標出設定起點的地方可以避開這個問題，並在結果裡附上備註，`try_decode` 則一律在這裡斷開，結果裡同樣會註明
- 檔案格式只處理 ELF，加殼只處理 UPX；超過 50 MB 的樣本，或脫殼後超過 200 MB 的樣本，會被拒絕
- YARA 規則比對樣本和乾淨執行檔的時間合計以兩分鐘為限，沒掃完的規則會被退回，因為無法確認它不會誤判
- YARA 規則測試的是它的行為，內文則是模型寫的：條件裡只要有一個分支命中樣本就算通過，所以規則可以另外帶有樣本裡沒有的字串或條件，這些部分可能命中不相干的檔案，而用來測誤判的乾淨執行檔全是 Linux 程式；規則內文裡的主機名稱也不會被檢查，部署前請先讀過規則
- 樣本有加殼時，規則比對的是脫殼後的內容，依設定表寫出的規則不會命中交進來的那個加殼檔，而 STIX 匯出用 SHA-256 標示的正是那個檔案
- 驗證能證明一個值存在於樣本中，但不能證明模型賦予它的角色，例如兩個位址中哪個是 C2、哪個是誘餌；角色的判斷是模型對程式碼的解讀，請對照它引用的函式自行確認
- 系統呼叫只在確定的時候才標上名稱：對象是只做一個已知系統呼叫的小函式，支援 32 位元的 ARM、MIPS（o32）、x86、PowerPC、SPARC、SuperH、m68k，以及 x86-64；其他處理器不會有名稱，不符合這條規則的函式也不會有，所以沒被標名的呼叫仍然可能存在。標的是系統呼叫的名稱，不一定等於 libc 函式的名稱，例如關閉檔案串流的函式同樣會標成 `close`
- 單獨存放在設定表裡的埠號，是依兩個埠號的存放順序分給 C2 和回報位址的，和原版 Mirai 相同；存放順序相反的變種會被配反，報告裡會註明埠號是依順序分配的。PowerPC 的版本找不到這種埠號，因為反組譯器在那裡沒有留下指向它們的參照
- ATT&CK 編號只核對是否存在，這項技術是否真的符合樣本並不會檢查
- 自由文字裡只核對 IPv4 位址，而且只認一般的寫法，寫成 `203.0.113[.]7` 或中間加了空格的位址不會被認出來；模型寫在摘要裡的主機名稱也不會被檢查
- STIX 匯出只帶 SHA-256，沒有 MD5 和 SHA-1
- 結果好壞取決於模型，分析手冊給每次分析的預算是約 12 次工具呼叫；工具呼叫累計到回合數上限的三倍（預設是 90 次）時，分析會就此結束，改為顯示抽取工具找到的結果

## 使用責任

這是防禦研究和教學用的工具，不附帶任何惡意程式。請自行確保樣本的取得方式合法，並依照所屬單位和網路的規定處理。報告裡的指標描述的是被分析的那個樣本，可能已經過時，也可能和無關的主機共用，採取行動前請先確認。

## 第三方軟體

容器映像檔在建置時會安裝 Ghidra（Apache-2.0）、UPX（GPL-2.0-or-later）、7-Zip（LGPL）、YARA（BSD-3-Clause）、OpenAI Python SDK（Apache-2.0）和 pytest（MIT），這個 repo 不散布其中任何一項。樣本則依 [MalwareBazaar](https://bazaar.abuse.ch/) 的使用條款取得。

網頁介面用的字體（Chakra Petch 和 JetBrains Mono，皆採 SIL Open Font License 1.1）同樣在建置時下載，並由 app 自己提供，所以頁面開著的時候不會向外連線載入任何東西。

`perseus/attack.json` 列出 MITRE ATT&CK Enterprise 20.2 的技術編號和名稱，取自 MITRE 公布的 STIX 資料。© 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation. 授權條款在 [`perseus/attack.LICENSE.txt`](perseus/attack.LICENSE.txt)。

## 背景

Perseus 源自 AIS3 2026 的一個專題，原本想用固定的多階段流程逆向任意惡意程式。評審認為範圍太大，所以這個版本只做一個家族，並把「用模型檢查模型」改成「和工具輸出核對」。

## 授權

[MIT](LICENSE)
