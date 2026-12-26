"""Neutrosophic integers a + bI (I*I = I) and neutrosophic RSA. From SIL7159 Assignment 2.

Every operation runs on the two coordinates phi(a + bI) = (a, a + b) independently.
Pairs (a, b) in this file always mean a + bI; to_coords() and from_coords() convert.

Changed for this project:
  - transcript_value() hashes to the full size of the modulus (see full_domain_hash)
  - the helpers used only by the neutrosophic Diffie-Hellman are left out, because key
    agreement here runs over MODP group 14 (dh.py)
"""
import math
import gmpy2
import hashlib
import json
def to_coords(a,b):
    return a, a+b
def from_coords(u,v):
    return u, v-u
def addco(A,B):
    a,b=A
    c,d=B
    return a+c, b+d
def mulco(A,B):
    a,b=A
    c,d=B
    return a*c, (a+b)*(c+d)-a*c
def gcd(a, b):
    a = abs(a)
    b = abs(b)
    while b != 0:
        a,b = b,(a % b)
    return a
def gcdco(A,B):
    a,b=A
    c,d=B
    if(gcd(a,c)==1 and gcd(a+b,c+d)==1):
        return 1
    return -1
def phy(p):
    if(p==1):
        return 1
    if(gmpy2.is_prime(p)):
        return p-1;
    c=p
    remaining=p
    for i in range(2,math.isqrt(p)+1):
        if(gmpy2.is_prime(i) and remaining%i==0):
            c=c//i*(i-1)
            while remaining%i==0:
                remaining//=i
    if remaining>1:
        c=c//remaining*(remaining-1)
    return c
def phyco(A):
    a,b=A
    return phy(a), phy(a+b)-phy(a)
def expoco(A,B,Modulus):
    a,b=A
    c,d=B
    e,f=Modulus
    return pow(a,c,e), pow(a+b,c+d,e+f)-pow(a,c,e)
def euclidgcd(a,b):
    if(a==0):
        return b,0,1
    gcd,x1,y1=euclidgcd(b%a,a)
    x=y1-(b//a)*x1
    y=x1
    return gcd,x,y
def inv(a,m):
    gcd,x,y=euclidgcd(a,m)
    if(gcd!=1):
        return -1
    else:
        return x%m
def invco(E,M):
    a,b=E
    e,f=M
    s=inv(a,e)
    t=inv(a+b,e+f)-s
    if(s==-1 or (t+s)==-1):
        return -1
    s1,t1=s,t
    if(s<0):
        s1=e+s
    if(t<0):
        t1=e+f+t
    return s1,t1


def make_rsa(p1,q1,p2,q2,e=65537):
    N=from_coords(p1*q1,p2*q2)
    T=from_coords((p1-1)*(q1-1),(p2-1)*(q2-1))
    E=from_coords(e,e)
    D=invco(E,T)
    if D==-1:
        raise ValueError("RSA exponent is not invertible")
    return N,E,D

def full_domain_hash(label,raw,n):
    # SHA-256 in counter mode, at least 128 bits longer than n, then reduced mod n.
    # A bare 256-bit digest would leave seven eighths of a 2048-bit value zero, and small
    # values are what multiplicative forgeries on RSA signatures need. Covering the whole
    # modulus is the standard fix (RSA-FDH, Bellare and Rogaway 1996).
    out=b''
    counter=0
    while len(out)*8<n.bit_length()+128:
        out+=hashlib.sha256(label+counter.to_bytes(4,'big')+raw).digest()
        counter+=1
    return int.from_bytes(out,'big')%n

def transcript_value(fields,N):
    raw=json.dumps(fields,sort_keys=True,separators=(',',':')).encode()
    n1,n2=to_coords(*N)
    return from_coords(full_domain_hash(b'coordinate-1|',raw,n1),full_domain_hash(b'coordinate-2|',raw,n2))

def rsa_sign(fields,D,N):
    return expoco(transcript_value(fields,N),D,N)

def rsa_verify(fields,signature,E,N):
    return expoco(signature,E,N)==transcript_value(fields,N)
