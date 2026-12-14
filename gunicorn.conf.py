import os

bind = f"0.0.0.0:{os.environ.get('PORT', '10000')}"
workers = int(os.environ.get("WEB_CONCURRENCY", "2"))
threads = 4
timeout = 30
# No access log: it never contains request bodies, but keep the footprint minimal.
accesslog = None
errorlog = "-"
loglevel = "warning"
forwarded_allow_ips = "*"
