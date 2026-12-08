# RULES.md — `sentinel-agent` Değiştirilemez Mühendislik ve Güvenlik Kuralları

## Kural 1: Kritik Süreç ve Altyapı Koruması (Self-Lockout Önleme)
- **Asla Sonlandırılmayacak Süreçler:** `pid <= 1`, `init`, `systemd`, `launchd`, `kernel_task`, `sshd`, `nginx`, `postgres`, `ollama`, `sentinel-agent`, `sentinel-sensor` ve aktif olayın `PPID` (ebeveyn) ana servisleri hiçbir koşulda `kill_process` hedefi olamaz. Yalnızca zararlı alt süreç (`child PID`) hedeflenebilir.
- **Asla Engellenmeyecek IP Adresleri:** Loopback (`127.0.0.0/8`, `::1`), link-local (`169.254.0.0/16`), `0.0.0.0` ve tanımlı yönetim/bastion subnetleri (`10.0.0.0/24` içindeki allowlist adresleri) `block_ip` ile engellenemez.
- **Varsayılan Güvenli Mod:** Tüm test ve geliştirme çalıştırmalarında aksi açıkça belirtilmedikçe `--dry-run=true` aktif kalmalıdır.

## Kural 2: UDS Protokol ve Şema Bütünlüğü
- Haberleşme `/tmp/sentinel.sock` (`0600` dosya izni) üzerinden satır bazlı NDJSON formatında yürür.
- `SensorEvent` → `ResponsePlan` → `ExecutionReport` sırası ve JSON anahtar isimleri değiştirilirse aynı commit içinde hem `go-orchestrator/internal/protocol/types.go` hem de `rust-sensor/src/protocol.rs` güncellenmelidir.

## Kural 3: LLM Çıktı Güvenliği ve Normalizasyon
- LLM'den gelen hiçbir karar doğrudan icra katmanına iletilemez; mutlaka `guardrails.Evaluate` filtresinden geçmelidir.
- Model `confidence` değerini `0–100` aralığında döndürürse `0.0–1.0` aralığına normalize edilir. Güven skoru `< 0.70` olan yıkıcı aksiyonlar otomatik olarak `alert_only` seviyesine düşürülür.
- Allowlist içindeki yetkili yönetici oturumlarında (`admin_authorized == true` ve `failed_auth_count == 0`) LLM zararlı kararı üretse bile guardrail bunu `false_positive` / `no_action` olarak geçersiz kılar.

## Kural 4: Performans ve Bellek Disiplini
- **Rust Sensör (`triage` / `tailer`):** Sıcak döngüde (hot path) gereksiz heap tahsisinden kaçınılmalı, `Cow<'a, str>` zero-copy yapısı korunmalıdır. Triyaj süresi olay başına `< 50 µs` sınırında kalmalıdır.
- **Go Orkestratör:** Bağlam toplama (`ContextCollector`) işlemleri sıralı değil, `goroutine` ve `context.WithTimeout` ile paralel yürütülmelidir.
- **Fast-Path Kuralı:** `triage_score >= 80` ile Rust katmanında anında müdahale edilen (`fast_path_applied == true`) aksiyonlar Go/LLM katmanında ikinci kez icra edilmez; Go yalnızca kök neden analizi ve ikincil tehdit taraması yapar.

## Kural 5: Kaynak Temizliği
- Canlı log takipçileri (`tailer.rs`) veya arka plan alt süreçleri (`/usr/bin/log stream`) başlatılırken `kill_on_drop(true)` ve `tx.closed()` sinyalleri zorunludur; test veya kapanış sonrası sistemde yetim (orphan) süreç bırakılamaz.