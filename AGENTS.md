# AGENTS.md — `sentinel-agent` Geliştirme ve Mimari Rehberi

Bu dosya, `sentinel-agent` kod tabanı üzerinde çalışan tüm yapay zeka ajanları ve geliştiriciler için bağlayıcı mimari kuralları tanımlar.

## 1. Proje Amacı ve Teknoloji Yığını
`sentinel-agent`, yüksek hızlı olay yakalama ve anında müdahaleyi **Rust**, eşzamanlı bağlam toplama ve LLM karar mekanizmasını **Go** ile birleştiren hibrit bir Siber Güvenlik Olay Müdahale (AI Incident Response) sistemidir.
- **Python Yasağı:** Çekirdek çalışma zamanında (sensor, orchestrator, executor) Python kullanılmaz.
- **Yerel LLM Motoru:** Varsayılan model Ollama (`http://localhost:11434/api/chat`) üzerinde `qwen2.5-coder:7b` modelidir.

## 2. Dizin Yapısı ve Sorumluluk Sınırları
- `rust-sensor/` — Tokio asenkron çalışma zamanı, zero-copy (`Cow<'a, str>`) telemetri ayrıştırma, kayan pencereli canlı log takibi (`tailer.rs`), Fast-Path refleks müdahale ve işletim sistemi seviyesi aksiyon icrası (`executor.rs`).
- `go-orchestrator/` — Unix Domain Socket sunucusu, `goroutine` tabanlı paralel bağlam toplama (`internal/tools`), yapılandırılmış JSON çıktılı Ollama istemcisi (`internal/llm`) ve katı güvenlik kuralları (`internal/guardrails`).
- `proto/` — Rust ve Go arasındaki NDJSON/UDS veri sözleşmesi (`protocol.md`). Go `internal/protocol/types.go` ile Rust `src/protocol.rs` alan adları birebir senkron kalmalıdır.
- `testdata/` — Regresyon test senaryoları (`01_` .. `04_`). Mevcut senaryolar silinmemeli, yeni senaryolar numaralandırılarak eklenmelidir.
- `scripts/` — Uçtan uca demo ve doğrulama betikleri (`run_demo.sh`).

## 3. Kod Değişikliği Öncesi ve Sonrası Zorunlu Kontroller
Herhangi bir dosyada değişiklik yaptıktan sonra şu kontroller çalıştırılmadan görev tamamlanmış sayılmaz:
1. **Rust Katmanı:**
   ```bash
   cd rust-sensor && cargo test && cargo build --release
   ```
2. **Go Katmanı:**
   ```bash
   cd go-orchestrator && go vet ./... && go test -count=1 -race ./... && go build -o bin/sentinel-agent ./cmd/agent
   ```
3. **Uçtan Uca UDS Doğrulaması:**
   ```bash
   ./scripts/run_demo.sh --mock-llm   # veya canlı Ollama ile: ./scripts/run_demo.sh
   ```
   Test veya kapanış sonrası sistemde yetim (`sentinel-agent`, `sentinel-sensor`, `/usr/bin/log stream`) süreç kalmadığı doğrulanmalıdır.