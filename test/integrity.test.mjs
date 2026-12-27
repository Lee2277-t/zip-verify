import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { test } from 'node:test'
import { crc32, readZip, verifyZip } from '../lib/verify.js'

function storedZip(names) {
  const locals = [], central = []
  let offset = 0
  for (const name of names) {
    const n = Buffer.from(name), d = Buffer.from('synthetic'), crc = crc32(d)
    const l = Buffer.alloc(30), c = Buffer.alloc(46)
    l.writeUInt32LE(0x04034b50, 0); l.writeUInt16LE(20, 4)
    l.writeUInt32LE(crc, 14); l.writeUInt32LE(d.length, 18); l.writeUInt32LE(d.length, 22); l.writeUInt16LE(n.length, 26)
    c.writeUInt32LE(0x02014b50, 0); c.writeUInt16LE(20, 4); c.writeUInt16LE(20, 6)
    c.writeUInt32LE(crc, 16); c.writeUInt32LE(d.length, 20); c.writeUInt32LE(d.length, 24); c.writeUInt16LE(n.length, 28); c.writeUInt32LE(offset, 42)
    locals.push(l, n, d); central.push(c, n); offset += l.length + n.length + d.length
  }
  const end = Buffer.alloc(22)
  end.writeUInt32LE(0x06054b50, 0); end.writeUInt16LE(names.length, 8); end.writeUInt16LE(names.length, 10)
  end.writeUInt32LE(central.reduce((sum, x) => sum + x.length, 0), 12); end.writeUInt32LE(offset, 16)
  return Buffer.concat([...locals, ...central, end])
}

test('verifier rejects incomplete directory, duplicate and unsafe paths; keeps valid ZIP/Zip64', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'zip-integrity-fixture-'))
  const save = (name, buffer) => { const file = path.join(dir, name); fs.writeFileSync(file, buffer); return file }
  try {
    const normal = storedZip(['a.txt'])
    assert.equal(verifyZip({ zipPath: save('valid.zip', normal) }).ok, true)
    const cutoff = Buffer.from(normal); const end = cutoff.length - 22
    cutoff.writeUInt16LE(2, end + 8); cutoff.writeUInt16LE(2, end + 10)
    assert.equal(verifyZip({ zipPath: save('partial.zip', cutoff) }).ok, false)
    const duplicate = save('duplicate.zip', storedZip(['a.txt', 'a.txt']))
    assert.equal(verifyZip({ zipPath: duplicate }).ok, false)
    assert.match(verifyZip({ zipPath: duplicate }).text, /重复/)
    assert.equal(verifyZip({ zipPath: save('traversal.zip', storedZip(['../a.txt'])) }).ok, false)

    const z64 = Buffer.alloc(56), locator = Buffer.alloc(20), regularEnd = Buffer.from(normal.subarray(end))
    z64.writeUInt32LE(0x06064b50, 0); z64.writeBigUInt64LE(44n, 4); z64.writeUInt16LE(45, 12); z64.writeUInt16LE(45, 14)
    z64.writeBigUInt64LE(1n, 24); z64.writeBigUInt64LE(1n, 32)
    z64.writeBigUInt64LE(BigInt(regularEnd.readUInt32LE(12)), 40); z64.writeBigUInt64LE(BigInt(regularEnd.readUInt32LE(16)), 48)
    locator.writeUInt32LE(0x07064b50, 0); locator.writeBigUInt64LE(BigInt(end), 8); locator.writeUInt32LE(1, 16)
    regularEnd.writeUInt16LE(0xffff, 8); regularEnd.writeUInt16LE(0xffff, 10); regularEnd.writeUInt32LE(0xffffffff, 12); regularEnd.writeUInt32LE(0xffffffff, 16)
    const zip64 = save('valid64.zip', Buffer.concat([normal.subarray(0, end), z64, locator, regularEnd]))
    assert.equal(readZip(zip64).entries.length, 1)
    assert.equal(verifyZip({ zipPath: zip64 }).ok, true)
  } finally {
    fs.rmSync(dir, { recursive: true, force: true })
  }
})
