use std::time::Instant;
fn sp(mut v:u32)->u32{v=(v|(v<<8))&0x00ff00ff;v=(v|(v<<4))&0x0f0f0f0f;v=(v|(v<<2))&0x33333333;(v|(v<<1))&0x55555555}
fn main(){let n=4096usize;let b=16usize;let m:Vec<f32>=(0..n*n).map(|i|(i*2654435761usize%1000) as f32*1e-3).collect();let x:Vec<f32>=(0..n).map(|i|i as f32*1e-4).collect();
let nb=n/b;let mut z=vec![0f32;n*n];for bi in 0..nb{for bj in 0..nb{let k=(sp(bj as u32)|(sp(bi as u32)<<1)) as usize*b*b;for i in 0..b{for j in 0..b{z[k+i*b+j]=m[(bi*b+i)*n+bj*b+j]}}}}
let mut y=vec![0f32;n];let mut best=[f64::MAX;2];for _ in 0..15{y.fill(0.);let t=Instant::now();for i in 0..n{let r=&m[i*n..(i+1)*n];let mut s=[0f32;16];for (c,d) in r.chunks_exact(16).zip(x.chunks_exact(16)){for q in 0..16{s[q]+=c[q]*d[q]}}y[i]=s.iter().sum()}best[0]=best[0].min(t.elapsed().as_secs_f64());std::hint::black_box(&y);
let mut a=vec![[0f32;16];n];let t=Instant::now();for bi in 0..nb{for bj in 0..nb{let k=(sp(bj as u32)|(sp(bi as u32)<<1)) as usize*b*b;let t=&z[k..k+b*b];let xs=&x[bj*b..bj*b+b];for i in 0..b{let r=&t[i*b..i*b+b];let s=&mut a[bi*b+i];for j in 0..16{s[j]+=r[j]*xs[j]}}}}for i in 0..n{y[i]=a[i].iter().sum()}best[1]=best[1].min(t.elapsed().as_secs_f64());std::hint::black_box(&y);}
println!("matvec 4096x4096 row-major {:.2} ms, Morton 16x16 tiles {:.2} ms",best[0]*1e3,best[1]*1e3)}
