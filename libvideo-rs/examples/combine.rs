//! Usage: cargo run --example combine -- <audio.m4a> <video.mp4> <out.mp4>
//! Mirrors `new CombinTask(audio, video, output).run()` and prints the
//! original-style result code.

use std::path::Path;
use std::process::ExitCode;

struct PrintProgress;
impl libvideo::CombinListener for PrintProgress {
    fn on_done(&mut self, code: i32) {
        println!("done: code {code}");
    }
    fn on_progress(&mut self, current: i32, total: i32) {
        println!("progress: {current}/{total}");
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 4 {
        eprintln!("usage: combine <audio.m4a> <video.mp4> <out.mp4>");
        return ExitCode::from(2);
    }
    let mut task = libvideo::CombinTask::new(&args[1], &args[2], &args[3]);
    task.set_listener(Box::new(PrintProgress));
    let code = task.run();
    let _ = Path::new(&args[3]); // output path, for clarity in future edits
    if code == 0 {
        ExitCode::SUCCESS
    } else {
        eprintln!("failed with code {code} ({} as unsigned)", code & 0xFF);
        ExitCode::from(1)
    }
}
