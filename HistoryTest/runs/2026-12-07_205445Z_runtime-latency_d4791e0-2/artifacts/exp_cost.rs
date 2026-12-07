use std::time::Instant;
fn main(){ let n=14*4096; let v:Vec<f32>=(0..n).map(|i| -((i%977) as f32)*0.01).collect(); let mut o=vec![0f32;n];
 let t=Instant::now(); let mut s=0f32; for _ in 0..24*50 { for (a,b) in v.iter().zip(o.iter_mut()){ *b=a.exp(); } s+=o[7]; }
 let ns=t.elapsed().as_nanos() as f64/(24.0*50.0*n as f64); println!("ns/exp {ns:.2} per-token-4k-24layers-ms {:.2} {s}", ns*n as f64*24.0/1e6);}
