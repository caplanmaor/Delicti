# live scripts/practice-daemon/live.py --minutes 1
import socket
import delicti_live as live

def connect():
    s = socket.create_connection(('127.0.0.1', 7000), 2)
    s.settimeout(0.5)
    return s

GOOD = [b'LOGIN guest\n', b'OPEN diary\n', b'SHOW\n', b'KEEP 1000\n', b'CLOSE\n', b'WAIT\n']

def make(rng):
    return live.vary(rng, GOOD[:5] if rng.random() < 0.9 else GOOD)

def play(conn, step):
    conn.sendall(step)
    return conn.recv(100)[:9].decode('latin1').strip()

def honest():
    s = connect()
    s.sendall(b'LOGIN guest\n')
    return s.recv(100).startswith(b'OK')

live.fuzz(live.Server(['/src/noted'], ready=7000), make, play, open=connect, honest=honest, wait=2)
