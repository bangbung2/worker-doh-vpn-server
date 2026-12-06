// Generate local, ignored built-in credentials; never print them or overwrite an existing file.
import {existsSync,writeFileSync,mkdirSync} from 'node:fs';
import {randomBytes} from 'node:crypto';
import {fileURLToPath} from 'node:url';
const file=fileURLToPath(new URL('../src/embedded.js',import.meta.url));
if(existsSync(file)){console.log('Private src/embedded.js already exists; preserved unchanged.');process.exit(0);}
const a=process.env.WORKER_ADMIN_KEY,v=process.env.WORKER_VPN_TOKEN;
if(process.env.CI&&(!a||!v))throw Error('CI setup requires WORKER_ADMIN_KEY and WORKER_VPN_TOKEN secrets. Never commit generated credentials.');
const admin=a||randomBytes(32).toString('base64url'),vpn=v||randomBytes(32).toString('base64url');
for(const value of [admin,vpn])if(!/^[\x21-\x7e]{32,1024}$/.test(value))throw Error('Credentials must contain 32–1024 ASCII non-space characters.');
if(admin===vpn)throw Error('Admin password and VPN token must be different.');
mkdirSync(fileURLToPath(new URL('../src/',import.meta.url)),{recursive:true});
writeFileSync(file,'// PRIVATE: generated locally; DO NOT commit or share.\nexport const ADMIN_KEY='+JSON.stringify(admin)+';\nexport const DEFAULT_VPN_TOKEN='+JSON.stringify(vpn)+';\n',{mode:0o600,flag:'wx'});
console.log('Private src/embedded.js created. Read it locally for the admin password. Values intentionally not printed.');
