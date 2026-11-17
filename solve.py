"""Recover the supplied SMS Organizer CTF artefacts entirely offline."""
from pathlib import Path
import base64
import hashlib
import json
import re
import sqlite3
import xml.etree.ElementTree as ET
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad

BASE = Path(__file__).resolve().parent
USER = BASE / 'extracted/data/user/0/htb.blacowhait.smshijacker'
IV = b'itsforyousafety!'
FIXED_KEY = b'protectedfrommaliciousapptosteal'

prefs = ET.parse(USER / 'shared_prefs/ids.xml').getroot()
uuid = next(s.text for s in prefs.findall('string') if s.attrib['name'] == 'device_uuid')
key = AES.new(uuid.encode()[:32], AES.MODE_CBC, IV).encrypt(pad(FIXED_KEY, 16))[:32]
db = sqlite3.connect((USER / 'databases/smslog.db').resolve().as_uri() + '?mode=ro', uri=True)
db.row_factory = sqlite3.Row
notifications = []
for row in db.execute('SELECT * FROM sms_log ORDER BY posted_at, id'):
    d = dict(row)
    d['decrypted_text'] = unpad(AES.new(key, AES.MODE_CBC, IV).decrypt(base64.b64decode(d['text'])), 16).decode()
    notifications.append(d)
db.close()
last = [d for d in notifications if 'OTP' in d['decrypted_text']][-1]
otp = re.search(r'OTP for login is (\d+)', last['decrypted_text']).group(1)
resources = (BASE / 'resources.txt').read_text()
enc_c2 = re.search(r'resource 0x7f10001c .*?:string/app_base64:[^\n]*\n\s+\(string8\) "([^"\n]+)"', resources).group(1)
c2 = unpad(AES.new(FIXED_KEY, AES.MODE_CBC, IV).decrypt(base64.b64decode(enc_c2)), 16).decode()
apk = next((BASE / 'extracted/data/app').rglob('base.apk'))
findings = {
    'answers': [
        'htb.blacowhait.smshijacker',
        'android.permission.BIND_NOTIFICATION_LISTENER_SERVICE',
        '/data/data/htb.blacowhait.smshijacker/databases/smslog.db',
        last['title'],
        key.hex(),
        otp,
        c2,
    ],
    'database_path_alias': '/data/user/0/htb.blacowhait.smshijacker/databases/smslog.db',
    'device_uuid': uuid,
    'effective_database_key_hex': key.hex(),
    'fixed_endpoint_key_hex': FIXED_KEY.hex(),
    'fixed_iv_hex': IV.hex(),
    'notification_count': len(notifications),
    'latest_otp_notification_id': last['id'],
    'latest_otp_posted_at_ms': last['posted_at'],
    'latest_otp_plaintext': last['decrypted_text'],
    'notification_source_package': last['pkg'],
    'apk_sha256': hashlib.sha256(apk.read_bytes()).hexdigest(),
    'evidence': {
        'package_and_permission': ['manifest.txt:7', 'manifest.txt:66'],
        'key_derivation': 'classes3-dexdump.txt:5604',
        'db_insert_uses_derived_key': 'classes3-dexdump.txt:5948',
        'fixed_endpoint_key': 'classes3-dexdump.txt:5305',
        'endpoint_resource': 'resources.txt:15021',
        'endpoint_post_call': 'classes3-dexdump.txt:6245',
        'otp_record': 'notifications-decrypted.json:83',
    },
    'key_interpretation': 'First candidate for Q5 is the effective 32-byte database key: smsrepo.insert calls encrypt(text,context), which calls genKy(context). The fixed key only decrypts the app_base64 C2 resource and is an input to genKy.',
    'submission_status': 'not submitted by this offline analysis',
}
(BASE / 'notifications-decrypted.json').write_text(json.dumps(notifications, indent=2) + '\n')
(BASE / 'findings.json').write_text(json.dumps(findings, indent=2) + '\n')
print(json.dumps(findings, indent=2))
