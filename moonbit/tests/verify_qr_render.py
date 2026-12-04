import subprocess,re,sys
from PIL import Image
import zxingcpp
p=subprocess.Popen([sys.argv[1],__file__],stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,bufsize=1)
try:
 lines=[]
 for line in p.stdout:
  lines.append(line)
  if line.startswith('Nearby link: '):break
 uri=lines[-1].strip().removeprefix('Nearby link: ')
 rows=[re.findall(r'\x1b\[(40|47)m  ',line) for line in lines if '\x1b[' in line]
 if not rows: raise ValueError('no QR lines')
 im=Image.new('L',(len(rows[0]),len(rows)),255)
 for y,row in enumerate(rows):
  for x,c in enumerate(row):im.putpixel((x,y),0 if c=='40' else 255)
 im=im.resize((im.width*8,im.height*8),Image.Resampling.NEAREST)
 code=zxingcpp.read_barcode(im)
 print('QR pixels',im.size,'decoded',bool(code),'matches',bool(code and code.text==uri))
 if not code or code.text!=uri: raise SystemExit(1)
finally:
 p.terminate();p.wait(timeout=5)
