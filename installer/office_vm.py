"""Render Collabora CODE configuration and check its discovery and proof key."""

import base64
import binascii
import hashlib
import ipaddress
import json
from pathlib import PurePosixPath
import re
import struct
from urllib.parse import urlsplit
import xml.etree.ElementTree as ET

_CA_TARGET = "/etc/coolwsd/nextcloud-ca.pem"
_SHA = r"[a-f0-9]{64}"
_DNS_HOST = r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?"
_CODE_PRODUCT = "Collabora Online Development Edition"


def _origin(url, schemes):
    if not isinstance(url, str) or re.search(r"[\s\\\x00-\x1f\x7f]", url):
        raise ValueError("Invalid office origin")
    parsed = urlsplit(url)
    if (parsed.scheme not in schemes or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9.-]*(?::[0-9]+)?", parsed.netloc)
            or parsed.path not in ("", "/") or "?" in url or "#" in url or parsed.port == 0):
        raise ValueError("Office URLs must specify a root HTTP(S) origin without credentials")
    return parsed


def _callback_origin(url, public, nextcloud_address, direct):
    callback = _origin(url, ("https",) if direct else ("http",))
    if direct:
        if callback.hostname != public.hostname or (callback.port or 443) not in (443, public.port or 443):
            raise ValueError("Direct CODE callback must use the selected Nextcloud HTTPS authority")
    elif callback.hostname != nextcloud_address:
        raise ValueError("External TLS CODE callback must use the selected private Nextcloud address")
    return callback


def direct_callback_hostname(hostname):
    # IP literals and special loopback names bypass or can take priority over
    # the configured hosts entry, so cannot prove routing to the selected peer.
    if not re.fullmatch(_DNS_HOST, hostname) or hostname.endswith(".localhost"):
        raise ValueError("Direct office callbacks require a DNS hostname for the selected Nextcloud peer")
    return hostname


def _code_xml(original, public, callback, nextcloud_address, ca_target, support_key):
    """Set required CODE fields in the default XML from the pulled image."""
    if (not isinstance(original, str) or not 0 < len(original.encode()) <= 1024**2 or "\0" in original
            or re.search(r"<!DOCTYPE|<!ENTITY", original, re.IGNORECASE)):
        raise ValueError("Invalid or oversized CODE default XML")
    try:
        root = ET.fromstring(original, parser=ET.XMLParser(target=ET.TreeBuilder(insert_comments=True)))
    except ET.ParseError:
        raise ValueError("Invalid CODE default XML") from None
    if root.tag != "config":
        raise ValueError("Unexpected CODE configuration root")

    def one(path):
        nodes = root.findall(path)
        if len(nodes) != 1:
            raise ValueError(f"CODE configuration layout changed: expected one {path}")
        return nodes[0]

    settings = {
        "server_name": public.netloc, "net/service_root": "/collabora", "net/proto": "IPv4",
        "ssl/enable": "false", "ssl/termination": "true", "ssl/ssl_verification": "true",
        "storage/ssl/as_scheme": "true", "admin_console/enable": "false",
        "security/capabilities": "true", "security/seccomp": "true",
    }
    if ca_target:
        settings["storage/ssl/ca_file_path"] = ca_target
    if support_key is not None:
        # Vendor builds may log key material at information level. Only the
        # isolated, unlogged native probe raises it.
        settings.update({
            "logging/level_startup": "warning",
            "logging/level": "warning",
            "logging/most_verbose_level_settable_from_client": "warning",
        })
        one("logging/file").set("enable", "false")
        key = one("support_key") if root.find("support_key") is not None else ET.SubElement(root, "support_key")
        key.text = support_key
    for path, value in settings.items():
        one(path).text = value
    port = callback.port or (443 if callback.scheme == "https" else 80)
    host = f"{callback.scheme}://{re.escape(callback.hostname)}:{port}"
    groups = one("storage/wopi/alias_groups")
    for child in list(groups):
        groups.remove(child)
    groups.set("mode", "groups")
    group = ET.SubElement(groups, "group")
    ET.SubElement(group, "host", {"allow": "true"}).text = host
    for path in ("net/post_allow", "net/lok_allow"):
        allowed = one(path)
        for child in list(allowed):
            allowed.remove(child)
        if path == "net/post_allow":
            allowed.set("allow", "true")
        ET.SubElement(allowed, "host").text = nextcloud_address + "/32"
    return ET.tostring(root, encoding="unicode") + "\n"


def collabora_configuration(original, *, public_url, callback_url, nextcloud_address, direct_callback, custom_ca=False,
                            support_key=None):
    """Render CODE's public origin and the exact trusted WOPI callback peer."""
    ca_target = _CA_TARGET if custom_ca else None
    public = _origin(public_url, ("https",))
    if direct_callback:
        direct_callback_hostname(public.hostname)
    nextcloud_address = str(ipaddress.IPv4Address(nextcloud_address))
    callback = _callback_origin(callback_url, public, nextcloud_address, direct_callback)
    return _code_xml(original, public, callback, nextcloud_address, ca_target, support_key)


def public_proof_sha256(pem):
    """Fingerprint the public key's DER bytes for comparison with discovery."""
    lines = pem.splitlines()
    try:
        if not 0 < len(pem) <= 4096 or lines[0] != "-----BEGIN PUBLIC KEY-----" or lines[-1] != "-----END PUBLIC KEY-----":
            raise ValueError
        der = base64.b64decode("".join(lines[1:-1]), validate=True)
        if not der:
            raise ValueError
    except (ValueError, IndexError):
        raise ValueError("CODE did not return its public proof key") from None
    return hashlib.sha256(der).hexdigest()


def _rsa_public_spki(modulus, exponent):
    """Encode public RSA parameters as SPKI DER, not a signature implementation."""
    def tlv(tag,value):
        size=len(value)
        length=bytes([size]) if size<128 else bytes([0x80+(size.bit_length()+7)//8])+size.to_bytes((size.bit_length()+7)//8,'big')
        return bytes([tag])+length+value
    def integer(value):
        raw=value.to_bytes((value.bit_length()+7)//8,'big')
        return tlv(2,(b'\0' if raw[0]&0x80 else b'')+raw)
    rsa=tlv(0x30,integer(modulus)+integer(exponent))
    algorithm=bytes.fromhex('300d06092a864886f70d0101010500')
    return tlv(0x30,algorithm+tlv(3,b'\0'+rsa))


def validate_collabora_endpoints(public_url, discovery, capabilities, *, expected_public_key_sha256=None,
                                 commercial=False):
    """Pure bounded endpoint contract, not a WOPI signature/editor certification."""
    public = _origin(public_url, ("https",))
    if expected_public_key_sha256 is not None and (not isinstance(expected_public_key_sha256,str)
            or not re.fullmatch(_SHA,expected_public_key_sha256)):
        raise ValueError('Invalid provisioned CODE public key identity')
    if (not isinstance(discovery,bytes) or not 0<len(discovery)<=1024**2
            or not isinstance(capabilities,bytes) or not 0<len(capabilities)<=65536
            or b'\0' in discovery or b'<!DOCTYPE' in discovery.upper() or b'<!ENTITY' in discovery.upper()):
        raise ValueError('CODE endpoint responses exceed bounds or contain unsupported XML declarations')
    def unique(pairs):
        result={}
        for key,value in pairs:
            if key in result:raise ValueError('Duplicate CODE capabilities key')
            result[key]=value
        return result
    try:
        root=ET.fromstring(discovery.decode('utf-8'))
        caps=json.loads(capabilities.decode('utf-8'),object_pairs_hook=unique)
        product = caps.get("productName") if isinstance(caps, dict) else None
        if (root.tag!='wopi-discovery' or not isinstance(product, str) or not product
                or (commercial and product == _CODE_PRODUCT)
                or (not commercial and product != _CODE_PRODUCT)
                or not isinstance(caps.get('productVersion'),str) or not 0<len(caps['productVersion'])<=128
                or re.search(r'[\x00-\x1f\x7f]',caps['productVersion'])):
            raise ValueError('Collabora capabilities do not identify the selected product')
        actions=root.findall('.//action')
        if not 0<len(actions)<=4096:raise ValueError('CODE discovery has no bounded editor action set')
        editors=0
        for action in actions:
            value=action.get('urlsrc')
            if not isinstance(value,str) or len(value)>4096 or re.search(r'[\s\\\x00-\x1f\x7f]',value):
                raise ValueError('CODE discovery contains an invalid editor URL')
            url=urlsplit(value)
            getinfo=action.get('name')=='getinfo'
            allowed_path=(url.path=='/collabora/hosting/capabilities' if getinfo
                          else url.path.startswith('/collabora/browser/'))
            if (url.scheme!='https' or url.netloc!=public.netloc or url.username or url.password or url.fragment
                    or not allowed_path or '%' in url.path
                    or '..' in PurePosixPath(url.path).parts):
                raise ValueError('CODE discovery editor authority/path differs from selected public URL')
            if action.get('name') in ('edit','editnew','view','view_comment'):editors+=1
        if not editors:raise ValueError('CODE discovery has no supported editor action')
        proofs=root.findall('proof-key')
        if len(proofs)!=1:raise ValueError('CODE discovery lacks one native proof key')
        proof=proofs[0]
        def decode(name,maximum):
            value=proof.get(name)
            if not isinstance(value,str) or not 0<len(value)<=maximum:raise ValueError('Missing/bounded CODE public proof field')
            raw=base64.b64decode(value,validate=True)
            if not raw or base64.b64encode(raw).decode()!=value:raise ValueError('Noncanonical CODE public proof field')
            return value,raw
        value,blob=decode('value',4096)
        _,modulus=decode('modulus',512)
        _,exponent=decode('exponent',16)
        if len(modulus)!=256 or int.from_bytes(modulus,'big').bit_length()!=2048 or int.from_bytes(exponent,'big')!=65537:
            raise ValueError('CODE discovery proof is not the selected RSA2048 public shape')
        # Microsoft PUBLICKEYBLOB: BLOBHEADER, RSA1 header and little-endian
        # modulus. Require that its public material agrees with the XML fields.
        if len(blob)!=276:raise ValueError('Invalid CODE public CSP key encoding')
        kind,version,reserved,algorithm,magic,bits,pubexp=struct.unpack('<BBHIIII',blob[:20])
        if ((kind,version,reserved,magic,bits)!=(6,2,0,0x31415352,2048)
                or algorithm not in (0xA400,0x2400) or pubexp!=int.from_bytes(exponent,'big')
                or blob[20:]!=modulus[::-1]):
            raise ValueError('CODE public CSP key and XML parameters disagree')
        public_key_sha256=hashlib.sha256(_rsa_public_spki(int.from_bytes(modulus,'big'),pubexp)).hexdigest()
        if expected_public_key_sha256 is not None and public_key_sha256!=expected_public_key_sha256:
            raise ValueError('CODE discovery does not use the provisioned public key')
        fingerprint=hashlib.sha256(value.encode()).hexdigest()
        return {'product_version':caps['productVersion'],'discovery_actions':len(actions),
                'proof_sha256':fingerprint,'public_key_sha256':public_key_sha256,
                'public_url':public.geturl().rstrip('/')+'/collabora/','editing_verified':False}
    except (ET.ParseError,UnicodeError,binascii.Error,TypeError):
        raise ValueError('Malformed CODE discovery/capabilities response') from None


def read_collabora_discovery(run, *, address, public_url, expected_public_key_sha256, commercial=False):
    """Fetch bounded private discovery and compare its provisioned public key."""
    if not isinstance(expected_public_key_sha256, str) or not re.fullmatch(_SHA, expected_public_key_sha256):
        raise ValueError("CODE endpoint inspection requires its provisioned public key identity")
    program = '''import base64,json,time,urllib.request,urllib.error,sys
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs): raise ValueError('Unexpected CODE endpoint redirect')
opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect())
base='http://'+sys.argv[1]+':8081/collabora/hosting/'
deadline=time.monotonic()+120
while time.monotonic()<deadline:
    try:
        values={}
        for name,limit in (('discovery',1048576),('capabilities',65536)):
            with opener.open(base+name,timeout=5) as response:
                if response.status!=200: raise ValueError('Unexpected CODE endpoint status')
                body=response.read(limit+1)
            if not 0<len(body)<=limit: raise ValueError('CODE endpoint response exceeded bounds')
            values[name]=base64.b64encode(body).decode()
        print(json.dumps(values));break
    except urllib.error.HTTPError as error:
        if error.code not in (502,503,504): raise
    except OSError: pass
    time.sleep(2)
else:raise SystemExit('CODE endpoint readiness deadline expired')
'''
    response = run(("python3", "-c", program, str(ipaddress.IPv4Address(address))), timeout=135)
    try:
        if len(response.stdout) > 2*1024**2:
            raise ValueError
        value = json.loads(response.stdout)
        if not isinstance(value, dict) or set(value) != {"discovery", "capabilities"}:
            raise ValueError
        discovery = base64.b64decode(value["discovery"], validate=True)
        capabilities = base64.b64decode(value["capabilities"], validate=True)
    except (ValueError, TypeError, binascii.Error):
        raise ValueError("CODE endpoint transport returned no valid bounded response") from None
    return validate_collabora_endpoints(public_url, discovery, capabilities, commercial=commercial,
                                        expected_public_key_sha256=expected_public_key_sha256)
