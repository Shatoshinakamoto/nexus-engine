import sys, wave, numpy as np
sys.path.insert(0, '/home/user/scratch/venv/lib/python3.13/site-packages')
from transformers.models.gemma3n.feature_extraction_gemma3n import create_fb_matrix
w = wave.open(sys.argv[1]); pcm = np.frombuffer(w.readframes(w.getnframes()), '<i2').astype(np.float32) / 32768.0
x = pcm.astype(np.float64); n = len(x); L = -(-n // 128) * 128; x = np.pad(x, (0, L - n))
frames = (L - 513) // 160 + 1
win = 0.5 * (1 - np.cos(2 * np.pi * np.arange(512) / 512))
fb = create_fb_matrix(513, 125.0, 7600.0, 128, 16000, 1024)
out = np.zeros((frames, 128))
for f in range(frames):
    s = x[f*160:f*160+513]
    fr = np.concatenate([s[:1]*0.03, s[1:-1] - 0.97*s[:-2]]) * win
    mag = np.abs(np.fft.rfft(fr, 1024))
    out[f] = np.log(np.maximum(mag @ fb, 1e-5))
ref = np.fromfile(sys.argv[2], '<f4').reshape(frames, 128)
d = np.abs(out - ref); i = np.unravel_index(d.argmax(), d.shape)
print('f64 emu vs HF max', d.max(), i, out[i], ref[i], 'fb dtype', fb.dtype)
