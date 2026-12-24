const fs=require('node:fs'),assert=require('node:assert/strict')
const expectedMark = Number(process.argv[3])
assert.ok([0x1000,0x2000].includes(expectedMark))
const rules=fs.readFileSync(process.argv[2],'utf8').trim().split(/\r?\n/)
const [d,s]=rules.filter(r=>r.includes('@th,'))
assert.equal(s,undefined)
assert.match(d,/udp length 82 @th,64,32 0x00010046/)
assert.ok(rules.some(line=>line.includes('udp dport { 19294-19344, 50000-50100 }')))
assert.ok(!rules.some(line=>line.includes('2112a442')))
let n=0
function packetCheck(line,b) {
 const range = line.match(/udp length (>= )?(\d+)/)
 if (range[1]? b.length<Number(range[2]):b.length!==Number(range[2])) return false
 for (let [,start,len,mask,v] of line.matchAll(/@th,(\d+),(\d+) (?:& (0x[0-9a-f]+) == )?(0x[0-9a-f]+|0)/g)){
   const raw=BigInt('0x'+b.subarray(+start/8,(+start + +len)/8).toString('hex'))
   if((mask? raw&BigInt(mask):raw)!==BigInt(v))return false
 }
 return true
}
function match(buf,yes){assert.equal(packetCheck(d,buf),yes);n++}
const packet=Buffer.alloc(82);packet.writeUInt16BE(82,4);packet.writeUInt16BE(1,8);packet.writeUInt16BE(70,10);packet.writeUInt32BE(0x1234fedc,12)
match(packet,true); match(packet.slice(0,81),false)
for(let i=8;i<82;i++){const bad=Buffer.from(packet);bad[i]^=1; match(bad,(i>=12&&i<=15)||i>=80)}
const stun=Buffer.alloc(28);stun.writeUInt16BE(1,8);stun.writeUInt32BE(0x2112a442,12)
match(stun,false);match(stun.slice(0,27),false)
for(const i of [8,11,12,13,14,15]){
 const bad=Buffer.from(stun);bad[i]^=i===8?0xc0:1;match(bad,false)
}
match(Buffer.alloc(82),false)
const mask=rules.find(r=>r.includes('meta mark set')).match(/set meta mark & (0x[a-f0-9]+) \| (0x[a-f0-9]+)/)
for(let old=0;old<=0xffff;old++){
 const prev=(0xc9d10000|old)>>>0
 assert.equal(((prev&Number(mask[1]))|Number(mask[2]))>>>0, ((prev&~0xf000)|expectedMark)>>>0)
}
console.log(n,'packet checks OK (offline evaluation, not the nft parser). 65536 mark checks OK.')
