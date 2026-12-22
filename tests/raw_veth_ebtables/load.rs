use super::*;
use zeronat::pppoe::discovery::build_padt;

struct Session {
    client: Client,
    station: MacAddr,
    lease: MacAddr,
}

impl Session {
    async fn open(lab: &Lab, index: u8) -> Result<Self> {
        let station = MacAddr([2, 0, 0, 0, 3, index]);
        let (client, lease) = lab.establish_from(&format!("load{index}"), station).await?;
        assert_ne!(station, lease);
        Ok(Self {
            client,
            station,
            lease,
        })
    }

    async fn exchange(&mut self, lab: &Lab, sequence: u64) -> Result<()> {
        let mut payload = [0x55; 1280];
        payload[..8].copy_from_slice(&sequence.to_be_bytes());
        self.client
            .send(&session(AC, self.station, &payload))
            .await?;
        assert_eq!(lab.upstream().await?, session(AC, self.lease, &payload));
        lab.wan
            .get_ref()
            .send_frame(&session(self.lease, AC, &payload))?;
        self.client
            .expect(&session(self.station, AC, &payload))
            .await
    }

    async fn close(mut self, lab: &Lab) -> Result<()> {
        self.client.send(&build_padt(self.station, AC, SID)).await?;
        assert_eq!(lab.upstream().await?, build_padt(self.lease, AC, SID));
        Ok(())
    }
}

async fn workload(lab: &Lab) -> Result<u64> {
    let mut active = Vec::new();
    for i in 0..10 {
        active.push(Session::open(lab, i).await?);
    }
    let stalled = [Session::open(lab, 10).await?, Session::open(lab, 11).await?];
    let flood = stalled
        .each_ref()
        .map(|s| session(s.lease, AC, &[0x55; 1472]));
    let burst = || -> io::Result<()> {
        for _ in 0..16 {
            for frame in &flood {
                lab.wan.get_ref().send_frame(frame)?;
            }
        }
        Ok(())
    };
    let stalled_tx = |ports: &[BridgeEntry]| {
        stalled.each_ref().map(|s| {
            let port = ports.iter().find(|p| p.macs == [s.station.0]).unwrap();
            port.tx_frames
        })
    };

    // Wait for both TCP windows to fill before timing the active clients.
    let mut blocked = [0; 2];
    let warmup = Instant::now();
    loop {
        assert!(warmup.elapsed() < WAIT, "consumers did not stall");
        for _ in 0..32 {
            burst()?;
            sleep(Duration::from_millis(1)).await;
        }
        let tx = stalled_tx(&lab.ports().await?);
        if tx == blocked && tx.iter().all(|&n| n > 2) {
            break;
        }
        blocked = tx;
    }

    let mut rounds = 0;
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(5) {
        for s in &mut active {
            s.exchange(lab, rounds).await?;
        }
        burst()?;
        rounds += 1;
    }
    for i in 12..32 {
        let mut cycle = Session::open(lab, i).await?;
        cycle.exchange(lab, rounds).await?;
        cycle.close(lab).await?;
    }
    assert!(rounds * 16 > 64);
    assert_eq!(stalled_tx(&lab.ports().await?), blocked);
    for mut s in active {
        s.exchange(lab, rounds).await?;
        s.close(lab).await?;
    }
    drop(stalled);
    lab.wait_for_disconnect().await?;
    lab.assert_no_tx().await?;
    Ok(rounds)
}

async fn refill(lab: &Lab) -> Result<()> {
    let mut sessions: Vec<Session> = Vec::new();
    for i in 32..64 {
        let s = Session::open(lab, i).await?;
        assert!(sessions.iter().all(|other| other.lease != s.lease));
        sessions.push(s);
    }
    assert_eq!(lab.ports().await?.len(), 32);
    for s in &mut sessions {
        s.exchange(lab, 0).await?;
    }
    drop(sessions);
    lab.wait_for_disconnect().await?;
    lab.assert_no_tx().await
}

fn fds(pid: u32) -> io::Result<usize> {
    fs::read_dir(format!("/proc/{pid}/fd"))?.try_fold(0, |n, fd| fd.map(|_| n + 1))
}

fn sample(pid: u32, exiting: bool) -> Result<u64> {
    let status = fs::read_to_string(format!("/proc/{pid}/status"))?;
    let value = |name: &str| -> Result<u64> {
        let line = status.lines().find_map(|line| line.strip_prefix(name));
        Ok(line
            .and_then(|s| s.split_whitespace().next())
            .ok_or_else(|| format!("missing {name} in server status"))?
            .parse()?)
    };
    assert_eq!(value("Threads:")?, 1);
    // Linux drops the memory fields before the child becomes waitable.
    if exiting && !status.contains("VmHWM:") {
        return Ok(0);
    }
    let peak = value("VmHWM:")?;
    assert!(peak <= 24576, "VmHWM exceeded 24 MiB: {peak} kB");
    Ok(peak)
}

#[test]
#[ignore = "requires root netns"]
fn raw_load_budget() -> Result<()> {
    in_netns(async {
        let lab = Lab::new()?;
        let bin =
            std::env::var_os("ZERONAT_BIN").unwrap_or_else(|| env!("CARGO_BIN_EXE_zeronat").into());
        let ids: Vec<_> = (0..64).map(|i| format!("load{i}")).collect();
        let clients: Vec<_> = ids.iter().map(String::as_str).collect();
        let mut server = lab.start_server(Path::new(&bin), &clients, false).await?;
        installed(&chain_name(IFACE)?)?;
        let pid = server.0.id();
        lab.assert_no_tx().await?;
        let baseline = fds(pid)?;
        let idle = sample(pid, false)?;
        println!("Idle Threads=1 VmHWM={idle} kB fd={baseline}");

        let mut tick = tokio::time::interval(Duration::from_millis(20));
        let run = async {
            let rounds = workload(&lab).await?;
            assert_eq!(fds(pid)?, baseline);
            refill(&lab).await?;
            Ok::<_, zeronat::Error>(rounds)
        };
        tokio::pin!(run);
        let rounds = loop {
            tokio::select! {
                result = &mut run => break result?,
                _ = tick.tick() => { sample(pid, false)?; }
            }
        };
        let drained = fds(pid)?;
        assert_eq!(drained, baseline);
        let mut peak = sample(pid, false)?;
        assert_eq!(unsafe { libc::kill(pid as libc::pid_t, libc::SIGTERM) }, 0);
        let start = Instant::now();
        while server.0.try_wait()?.is_none() {
            assert!(start.elapsed() < SHUTDOWN);
            peak = peak.max(sample(pid, true)?);
            sleep(Duration::from_millis(1)).await;
        }
        assert!(server.0.wait()?.success());
        check_cleanup()?;
        println!(
            "Raw load passed VmHWM={peak} kB ({:.10} MiB) Threads=1 fd={baseline}->{drained} \
             active=10 stalled=2 rounds={rounds} cycles=20 recovered=32 SIGTERM=0 chain=removed",
            peak as f64 / 1024.0
        );
        Ok(())
    })
}
