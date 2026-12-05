import fs from 'fs'; import { createRequire } from 'module';
const W=process.argv[2], LIB=process.argv[3];
const require=createRequire(W+'/package.json');
const solc=require('solc'); const {EVM}=require('@ethereumjs/evm'); const {Address,hexToBytes,bytesToHex}=require('@ethereumjs/util');
const harness=`pragma solidity ^0.8.18;
import { StringConversionUtils } from "./StringConversionUtils.sol";
contract H { using StringConversionUtils for string;
  function dot(string memory s) public pure returns (uint256){ return s.stringToUint(6); }          // Venmo, HDFC
  function comma(string memory s) public pure returns (uint256){ return s.stringToUint(0x2C, 6); } // Garanti
}`;
const out=JSON.parse(solc.compile(JSON.stringify({language:'Solidity',sources:{'H.sol':{content:harness},'StringConversionUtils.sol':{content:fs.readFileSync(LIB,'utf8')}},settings:{outputSelection:{'*':{'*':['evm.bytecode.object','evm.methodIdentifiers']}}}})));
if(out.errors?.some(e=>e.severity==='error')){console.log(out.errors);process.exit(1)}
const c=out.contracts['H.sol'].H; const evm=await EVM.create();
const dep=await evm.runCall({data:hexToBytes('0x'+c.evm.bytecode.object),gasLimit:10_000_000n});
const addr=dep.createdAddress;
const enc=s=>{const b=Buffer.from(s,'utf8');const pad=x=>x.toString(16).padStart(64,'0');let d=pad(32)+pad(b.length)+b.toString('hex').padEnd(Math.ceil(b.length/32)*64,'0');return d};
for (const [fn,sig] of [['dot','dot(string)'],['comma','comma(string)']]) for (const s of ['1,234.56','5.500','2.000,00','1.234,56','0.05']) {
  const r=await evm.runCall({to:addr,data:hexToBytes('0x'+c.evm.methodIdentifiers[sig]+enc(s)),gasLimit:1_000_000n});
  const ex=r.execResult; const v=ex.exceptionError?'REVERT':(Number(BigInt(bytesToHex(ex.returnValue)))/1e6).toString();
  console.log(`${fn.padEnd(5)} ${JSON.stringify(s).padEnd(11)} -> ${v}`);
}
