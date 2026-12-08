use std::error::Error;
use std::time::Instant;

use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::UnixStream;

use crate::executor::Executor;
use crate::protocol::{ExecutionReport, ResponsePlan, SensorEvent};

/// Persistent Unix Domain Socket client for 3-frame NDJSON incident exchange.
pub struct SensorClient {
    reader: BufReader<OwnedReadHalf>,
    writer: OwnedWriteHalf,
}

impl SensorClient {
    pub async fn connect(socket_path: &str) -> Result<Self, Box<dyn Error>> {
        let stream = UnixStream::connect(socket_path).await?;
        let (read_half, write_half) = stream.into_split();
        Ok(Self {
            reader: BufReader::new(read_half),
            writer: write_half,
        })
    }

    pub async fn send_and_execute(
        &mut self,
        event: &mut SensorEvent,
        executor: &mut Executor,
    ) -> Result<(ResponsePlan, ExecutionReport, f64), Box<dyn Error>> {
        let round_start = Instant::now();

        // Fast-Path reflex containment before Go/LLM round-trip when triage_score >= 80.
        executor.apply_fast_path(event);

        // Frame 1: SensorEvent -> go-orchestrator
        let mut payload = serde_json::to_vec(event)?;
        payload.push(b'\n');
        self.writer.write_all(&payload).await?;
        self.writer.flush().await?;

        // Frame 2: ResponsePlan <- go-orchestrator
        let mut line = String::new();
        let bytes = self.reader.read_line(&mut line).await?;
        if bytes == 0 {
            return Err("orchestrator closed UDS connection unexpectedly".into());
        }
        let plan: ResponsePlan = serde_json::from_str(&line)?;

        // Execute actions safely in simulation mode and send Frame 3: ExecutionReport
        let report = executor.execute_plan(&plan);
        let mut report_bytes = serde_json::to_vec(&report)?;
        report_bytes.push(b'\n');
        self.writer.write_all(&report_bytes).await?;
        self.writer.flush().await?;

        let rtt_ms = round_start.elapsed().as_secs_f64() * 1000.0;
        Ok((plan, report, rtt_ms))
    }
}
