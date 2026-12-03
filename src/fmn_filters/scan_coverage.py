"""Detector execution coverage, not packet capture completeness."""
from datetime import timedelta
from .scan_watch import closed_end,WINDOW

def coverage(q,hours=24,now=None):
    if hours not in (1,6,24): raise ValueError("Período inválido")
    end=closed_end(now)
    first=end-timedelta(hours=hours)+timedelta(minutes=WINDOW)
    raw=q("SELECT bucket_end,observed,signals FROM orby_scan_windows WHERE bucket_end>=%s AND bucket_end<=%s ORDER BY bucket_end",(first,end))
    by={t:(n,s) for t,n,s in raw}
    expected=[first+timedelta(minutes=WINDOW*i) for i in range(hours*60//WINDOW)]
    missing=[t for t in expected if t not in by]
    empty=[t for t in expected if t in by and by[t][0]==0]
    return dict(expected=len(expected),processed=len(expected)-len(missing),missing=missing,empty=empty,end=end)
