"""Independent byte-recording backends; no external proxy is contacted."""
import asyncio,logging,time,unittest
import httpcore
from httpcore._backends.base import NetworkBackend,NetworkStream,AsyncNetworkBackend,AsyncNetworkStream

TOKEN='fixture-proxy-token'
def ok():return b'HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok'
def denial():return b'HTTP/1.1 407 Bearer '+TOKEN.encode()+b'\r\nContent-Length: 0\r\n\r\n'
class Stream(NetworkStream):
 def __init__(self,reads):self.reads=list(reads);self.writes=[];self.closed=False
 def read(self,max_bytes,timeout=None):return self.reads.pop(0) if self.reads else b''
 def write(self,data,timeout=None):self.writes.append(bytes(data))
 def close(self):self.closed=True
 def start_tls(self,ssl_context,server_hostname=None,timeout=None):return self
 def get_extra_info(self,name):return None
class Backend(NetworkBackend):
 def __init__(self,scripts):self.scripts=list(scripts);self.streams=[]
 def connect_tcp(self,host,port,timeout=None,local_address=None,socket_options=None):
  s=Stream(self.scripts.pop(0));self.streams.append(s);return s
 def connect_unix_socket(self,*a,**k):raise AssertionError('no unix socket')
 def sleep(self,s):pass
class AStream(AsyncNetworkStream):
 def __init__(self,reads):self.stream=Stream(reads)
 async def read(self,max_bytes,timeout=None):return self.stream.read(max_bytes,timeout)
 async def write(self,data,timeout=None):self.stream.write(data,timeout)
 async def aclose(self):self.stream.close()
 async def start_tls(self,ssl_context,server_hostname=None,timeout=None):return self
 def get_extra_info(self,name):return None
class ABackend(AsyncNetworkBackend):
 def __init__(self,scripts):self.scripts=list(scripts);self.streams=[]
 async def connect_tcp(self,host,port,timeout=None,local_address=None,socket_options=None):
  s=AStream(self.scripts.pop(0));self.streams.append(s);return s
 async def connect_unix_socket(self,*a,**k):raise AssertionError('no unix socket')
 async def sleep(self,s):pass
def identity(scope='one',token=TOKEN):return httpcore.ProxyIdentity(scope,proxy_authorization='Bearer '+token)

class Contract(unittest.TestCase):
 def test_two_tenants_use_two_connections(self):
  b=Backend([[ok()],[ok()]]);inputs={'one':identity('one','first'),'two':identity('two','second')}
  with httpcore.ConnectionPool(proxy=httpcore.Proxy('http://proxy.invalid:8080'),network_backend=b,proxy_identity_callback=lambda r:inputs[r.extensions['tenant']]) as p:
   p.request('GET','http://origin.invalid/a',extensions={'tenant':'one'})
   p.request('GET','http://origin.invalid/a',extensions={'tenant':'two'})
  self.assertEqual(len(b.streams),2)
  self.assertIn(b'Bearer first',b''.join(b.streams[0].writes));self.assertNotIn(b'Bearer second',b''.join(b.streams[0].writes))
 def test_connect_keeps_origin_auth_but_strips_proxy_auth(self):
  b=Backend([[b'HTTP/1.1 200 Connection Established\r\n\r\n',ok()]])
  with httpcore.ConnectionPool(proxy=httpcore.Proxy('http://proxy.invalid:8080'),network_backend=b,proxy_identity_callback=lambda r:identity()) as p:
   p.request('GET','https://origin.invalid/a',headers=[(b'Authorization',b'Bearer origin'),(b'Proxy-Authorization',b'Bearer caller')])
  raw=b''.join(b.streams[0].writes);connect,inner=raw.split(b'\r\n\r\n',1)
  self.assertIn(TOKEN.encode(),connect);self.assertNotIn(b'Proxy-Authorization',inner);self.assertIn(b'Authorization: Bearer origin',inner)
 def test_forward_407_is_not_replayed(self):
  b=Backend([[b'HTTP/1.1 407 Required\r\nContent-Length: 0\r\n\r\n']])
  with httpcore.ConnectionPool(proxy=httpcore.Proxy('http://proxy.invalid:8080'),network_backend=b,proxy_identity_callback=lambda r:identity()) as p:
   r=p.request('POST','http://origin.invalid/a',content=b'one-operation')
   self.assertEqual(r.status,407)
  self.assertEqual(b''.join(b.streams[0].writes).count(b'POST '),1)
 def test_connect_407_exception_hides_reflected_credential(self):
  b=Backend([[denial()]])
  with httpcore.ConnectionPool(proxy=httpcore.Proxy('http://proxy.invalid:8080'),network_backend=b,proxy_identity_callback=lambda r:identity()) as p:
   with self.assertRaises(httpcore.ProxyError) as e:p.request('GET','https://origin.invalid/a')
  self.assertNotIn(TOKEN,str(e.exception),'proxy credential leaked in the public exception')
 def test_connect_407_trace_hides_reflected_credential(self):
  b=Backend([[denial()]]);events=[]
  with httpcore.ConnectionPool(proxy=httpcore.Proxy('http://proxy.invalid:8080'),network_backend=b,proxy_identity_callback=lambda r:identity()) as p:
   try:p.request('GET','https://origin.invalid/a',extensions={'trace':lambda name,info:events.append((name,repr(info)))})
   except httpcore.ProxyError:pass
  self.assertTrue(events);self.assertFalse(any(TOKEN in text for name,text in events),'proxy credential leaked in trace event')

class AsyncContract(unittest.IsolatedAsyncioTestCase):
 async def test_async_connect_exception_hides_reflected_credential(self):
  b=ABackend([[denial()]])
  async with httpcore.AsyncConnectionPool(proxy=httpcore.Proxy('http://proxy.invalid:8080'),network_backend=b,proxy_identity_callback=lambda r:identity()) as p:
   with self.assertRaises(httpcore.ProxyError) as e:await p.request('GET','https://origin.invalid/a')
  self.assertNotIn(TOKEN,str(e.exception),'async public exception leaked proxy credential')

if __name__=='__main__':unittest.main(verbosity=2)
