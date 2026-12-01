# Notes for 2026-12-01_101309Z_dp-accountant_04453c8

## 2026-12-01 10:13 UTC

Reference script (dpref.py), kept here so the run can be reproduced. Install: python3 -m venv v && v/bin/pip install --no-deps dp-accounting==0.4.4 && v/bin/pip install numpy scipy attrs mpmath absl-py (dm-tree, an optional dependency, does not build here and is not needed by the RDP accountant). Script:
    import dp_accounting as dpa
    from dp_accounting.rdp import rdp_privacy_accountant as r
    orders=list(range(2,257))
    for q,s,T,d in [(0.01,1.1,1000,1e-5),(256/60000,1.1,int(60*60000/256),1e-5),(0.05,1.0,200,1e-6),(1.0,4.0,10,1e-5),(0.2,2.0,50,1e-5)]:
      a=r.RdpAccountant(orders=orders)
      a.compose(dpa.PoissonSampledDpEvent(q,dpa.GaussianDpEvent(s)),T)
      print(q,s,T,d,repr(a.get_epsilon(d)))
Each printed value equals the constant pinned in crates/nexus-runtime/src/dp.rs test the_accountant_matches_the_dp_accounting_reference to within 1e-9.
