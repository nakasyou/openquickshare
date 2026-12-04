import socket,struct,subprocess,time,tempfile
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM,socket.IPPROTO_UDP)
s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
s.bind(('',5353))
s.setsockopt(socket.IPPROTO_IP,socket.IP_ADD_MEMBERSHIP,socket.inet_aton('224.0.0.251')+socket.inet_aton('127.0.0.1'))
s.settimeout(1)
with tempfile.TemporaryDirectory() as dest:
 p=subprocess.Popen(['_build/native/debug/build/cmd/receive/receive.exe','--advertise-ip','127.0.0.1','127.0.0.1:9301',dest],stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
 try:
  end=time.monotonic()+8
  while time.monotonic()<end:
   try: data,_=s.recvfrom(65536)
   except TimeoutError: continue
   if b'_FC9F5ED42C8A' in data and b'\x7f\x00\x00\x01' in data:
    print('mDNS packet advertised the requested 127.0.0.1 address')
    break
  else: raise RuntimeError('requested address not observed')
 finally:
  p.terminate();p.wait(timeout=5)
