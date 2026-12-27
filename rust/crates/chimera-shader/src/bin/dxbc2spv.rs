#![forbid(unsafe_code)]
//! CLI wrapper translating a DXBC SM4/SM5 binary file to SPIR-V 1.3 binary words.

use chimera_shader::translate_dxbc;
use std::env;
use std::fs;
use std::process;

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() != 3 {
        eprintln!("usage: dxbc2spv <input.dxbc> <output.spv>");
        process::exit(2);
    }
    let input = &args[1];
    let output = &args[2];
    let bytes = match fs::read(input) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("error reading {input}: {e}");
            process::exit(1);
        }
    };
    let translated = match translate_dxbc(&bytes) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("translation failed for {input}: {e}");
            process::exit(1);
        }
    };
    let mut out_bytes = Vec::with_capacity(translated.spirv.words.len() * 4);
    for w in &translated.spirv.words {
        out_bytes.extend_from_slice(&w.to_le_bytes());
    }
    if let Err(e) = fs::write(output, &out_bytes) {
        eprintln!("error writing {output}: {e}");
        process::exit(1);
    }
    println!(
        "dxbc2spv: stage={:?} chunks={} insns={} spirv_words={} id_bound={} -> {}",
        translated.program.stage,
        translated.container.chunks.len(),
        translated.program.instructions.len(),
        translated.spirv.words.len(),
        translated.spirv.words[3],
        output,
    );
}
