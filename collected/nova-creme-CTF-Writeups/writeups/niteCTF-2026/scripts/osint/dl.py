import concurrent.futures, requests, sys, os

COOKIE = "eyJpZCI6IjE3OTYiLCJuYW1lIjoibm92YSIsImV4cCI6MTc5NzY2Mzg0MTkxOH0.6m-xW5lKfFUIg4380aKAsGxId-op1Vxb4S6-MX5f6RM"
BASE = "https://osint.nitectf.com/img/challs/"
H = {"Cookie": "geosint_session=" + COOKIE}

def download(name, size):
    chunk = 512 * 1024
    ranges = [(s, min(s + chunk - 1, size - 1)) for s in range(0, size, chunk)]
    out = bytearray(size)
    def fetch(r):
        s, e = r
        for attempt in range(5):
            try:
                resp = requests.get(BASE + name, headers={**H, "Range": f"bytes={s}-{e}"}, timeout=60)
                if resp.status_code == 206:
                    data = resp.content
                    if len(data) == e - s + 1:
                        out[s:e+1] = data
                        return len(data)
            except Exception as ex:
                print("retry", s, ex, file=sys.stderr)
        return 0
    with concurrent.futures.ThreadPoolExecutor(max_workers=16) as ex:
        results = list(ex.map(fetch, ranges))
    got = sum(results)
    print(name, "got", got, "of", size)
    if got == size:
        with open(name, "wb") as f:
            f.write(out)
    else:
        print("INCOMPLETE", name)

if __name__ == "__main__":
    for name, size in [("chall1.png", 6641978), ("chall2.jpg", 4275993), ("chall6.png", 16730103), ("chall7.png", 6323667)]:
        download(name, size)
