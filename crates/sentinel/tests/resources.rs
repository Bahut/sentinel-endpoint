use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

/// Beban CPU nyata: dua kali jumlah inti selama ~15 detik harus membuat gerbang pemindaian terjadwal menolak.
#[test]
#[ignore = "membebani CPU host selama ±20 detik"]
fn scheduled_scans_defer_while_the_cpu_is_saturated() {
    let stop = Arc::new(AtomicBool::new(false));
    let cpus = std::thread::available_parallelism().unwrap().get();
    let workers: Vec<_> = (0..cpus * 2)
        .map(|_| {
            let stop = stop.clone();
            std::thread::spawn(move || {
                let mut x = 1_u64;
                while !stop.load(Ordering::Relaxed) {
                    x = x.wrapping_mul(6364136223846793005).wrapping_add(1);
                    std::hint::black_box(x);
                }
            })
        })
        .collect();
    let started = Instant::now();
    let mut deferred = false;
    while started.elapsed() < Duration::from_secs(20) {
        std::thread::sleep(Duration::from_secs(1));
        if !sentinel::config::system_resources_allow() {
            deferred = true;
            break;
        }
    }
    let deferred_after = started.elapsed();
    stop.store(true, Ordering::Relaxed);
    workers.into_iter().for_each(|w| w.join().unwrap());
    assert!(
        deferred,
        "gerbang tetap mengizinkan pemindaian di bawah beban penuh"
    );
    eprintln!("gerbang menolak setelah {deferred_after:?}");
}
