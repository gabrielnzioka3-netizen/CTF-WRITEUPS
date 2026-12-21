"""Build a synthetic zucker-like instance for testing. Returns dict."""
import random
from Crypto.Util.number import getPrime

def build(flag=None):
    if flag is None:
        flag = b'shellmates{' + b'z'*32 + b'}'
    P = int.from_bytes(flag[:11],'big')
    s = 64 + 8*(len(flag)-11)
    A = P << s
    Zmax = 1 << s
    m_int = int.from_bytes(flag,'big')
    r = int.from_bytes(random.randbytes(8),'big')
    x = (m_int << 64) | r
    z = x - A
    p = getPrime(512)
    q = getPrime(512)
    while (p-1) % 3 == 0 or (q-1) % 3 == 0:
        p = getPrime(512)
        q = getPrime(512)
    n = p*q
    c = pow(x, 3, n)
    f_coeffs = [ (A*A*A - c) % n, (3*A*A) % n, (3*A) % n, 1 ]
    return dict(flag=flag, A=A, Zmax=Zmax, z=z, x=x, n=n, c=c,
                f_coeffs=f_coeffs, s=s, P=P)

if __name__ == '__main__':
    d = build()
    print('built z bits', d['z'].bit_length())
