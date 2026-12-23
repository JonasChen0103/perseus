# Perseus

AI 逆向分析師，專門分析 Mirai 家族的 IoT 惡意程式。給它一個樣本，它會自動脫殼、反編譯，由模型依分析手冊呼叫唯讀工具，產出一份每個數值都經過自動驗證的報告和 YARA 偵測規則。

Perseus 沒有直視梅杜莎，而是看盾牌上的倒影。這個工具也不執行惡意程式，只讀它的反編譯碼。

設計背景和取捨見 [PLAN.md](PLAN.md)。

## 需要什麼

- Docker Desktop
- 一個 OpenAI 相容的模型端點（DeepSeek、LM Studio、Ollama 都可以）

## 啟動

```bash
cp .env.example .env        # 填入模型端點和金鑰
docker compose up -d --build
```

打開 http://127.0.0.1:8765 。

第一次建置要下載 Ghidra，大約需要幾分鐘。

## 放進樣本

- 在網頁貼上 MalwareBazaar 的 SHA256（需要在 `.env` 設定 `ABUSE_CH_AUTH_KEY`）。
- 或建立無害的測試樣本，它們只模仿 Mirai 設定表的結構，沒有任何網路或攻擊程式碼：

```bash
docker build -f docker/fixture.Dockerfile -t perseus-fixture .
docker run --rm -v perseus_inbox:/out perseus-fixture
```

## 常用指令

```bash
# 不需要模型的端到端自我測試（worker、Ghidra、工具、驗證）
docker compose exec app python3 -m perseus.selftest

# 從命令列跑一次分析
docker compose exec app python3 -m perseus.pipeline fixture-x64

# 普查：抓 30 個偵測名稱為 Mirai 的近期樣本，只跑確定性流程，結果寫到 runs/
docker compose exec app python3 -m perseus.census Mirai 30

# 直接呼叫 worker 的工具
docker compose exec worker python3 -m perseus.client extract_config '{"sha256":"<sha256>"}'
```

在 Windows 的 Git Bash 下，指令裡有 `/` 開頭的路徑時先執行 `export MSYS_NO_PATHCONV=1`。

換模型只要改 `.env` 再執行 `docker compose up -d`。

## 架構

```
app 容器（有網路）                       worker 容器（沒有網路）
執行迴圈、網頁、呼叫模型  ── Unix socket ──▶  脫殼、Ghidra、讀 bytes、解碼、規則比對
只拿到文字                                 樣本只存在這裡
```

| 路徑 | 內容 |
|---|---|
| `skills/mirai/` | 分析手冊（Agent Skills 格式）和原版 Mirai 對照 |
| `perseus/worker.py` | worker 的工具伺服器 |
| `perseus/intake.py` | 辨識、UPX 脫殼、被改過的 UPX header 修復 |
| `perseus/mirai.py` | 確定性的設定表抽取（單一位元組 XOR 暴力搜尋） |
| `ghidra_scripts/DumpProgram.java` | Ghidra 匯出腳本 |
| `perseus/agent.py`、`tools.py`、`llm.py` | 執行迴圈、工具定義、模型用戶端 |
| `perseus/verify.py` | 報告驗證 |
| `perseus/web.py`、`viewer.html` | 網頁 |
| `runs/` | 每次分析的事件紀錄，網頁可以重播（不進 git） |

## 安全

- 只做靜態分析，任何時候都不執行樣本。
- worker 容器沒有網路、非 root、根檔案系統唯讀、不掛載主機目錄，工作目錄禁止執行。
- 樣本以加密的 zip 進入 inbox volume，只在 worker 裡解開，不落在主機硬碟，不進 git。
- 模型只有唯讀工具，樣本內的文字一律當資料。
- 網頁只開在 `127.0.0.1`。

這套隔離不涵蓋容器逃逸等級的攻擊，也不適用於動態分析。
