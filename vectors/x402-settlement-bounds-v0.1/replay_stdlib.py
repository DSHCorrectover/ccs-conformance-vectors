#!/usr/bin/env python3
"""biubrave x402 settlement verifier conformance-v0.1.0 — stdlib-only offline replay.
Rebuilds both branch verdicts from the fixture's embedded rpcSnapshot logs.
Zero network, zero deps. Double-run idempotent (byte-identical output).
"""
import json, sys, hashlib

FX = sys.argv[1] if len(sys.argv) > 1 else 'conformance-v0.1.0.json'
raw = open(FX, 'rb').read()
d = json.loads(raw)

# --- constants (well-known, hardcoded) ---
ERC20_TRANSFER = '0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef'  # keccak256(Transfer(address,address,uint256))
EIP3009_AUTH_USED = '0x98de503528ee59b575ef0c0a2576a82497bfc029a5685b209e9ec333479b10a5'  # AuthorizationUsed(address,bytes32)

prov = d['provenance']
rct = d['rpcSnapshot']['eth_getTransactionReceipt']
logs = {l['logIndex']: l for l in rct['logs']}
snap_tx = rct['transactionHash']
finalized = int(prov['finalizedBlockDec'], 10)

def w2i(hexstr):  # 32-byte word -> int
    return int(hexstr, 16)
def addr(word_hex):  # left-padded address word -> lowercase
    return '0x' + word_hex[-40:].lower()

# --- provenance self-consistency (stdlib checks) ---
checks = []
def ck(name, ok, detail=''):
    checks.append((name, ok, detail))

ck('tx-hash-consistency', snap_tx == prov['transaction'] == d['rpcSnapshot']['eth_getTransactionByHash']['hash'])
ck('tx-status-success', rct['status'] == '0x1')
ck('block-consistency', rct['blockHash'] == prov['blockHash'] and int(rct['blockNumber'], 16) == int(prov['blockNumberDec'], 10))
ck('finalized-height', int(d['rpcSnapshot']['eth_getBlockByNumber_finalized']['number'], 16) == finalized)

usdc = prov['usdcContract'].lower()

# --- reconstruct transfer event ---
transfer = logs.get('0x25')
ck('transfer-topic0-is-erc20', bool(transfer) and transfer['topics'][0].lower() == ERC20_TRANSFER)
ck('transfer-emitter-is-usdc', bool(transfer) and transfer['address'].lower() == usdc)
t_from = addr(transfer['topics'][1])
t_to = addr(transfer['topics'][2])
t_amount = w2i(transfer['data'])

# --- reconstruct authorization event ---
auth = logs.get('0x24')
ck('auth-topic0-is-eip3009', bool(auth) and auth['topics'][0].lower() == EIP3009_AUTH_USED)
ck('auth-emitter-is-usdc', bool(auth) and auth['address'].lower() == usdc)
a_authorizer = addr(auth['topics'][1])
a_nonce = auth['topics'][2]

# --- branch verdicts (rebuilt from logs) ---
out = {}

# branch 2: amount-only — needs only amount + payTo match
f2 = next(x for x in d['fixtures'] if x['id'].endswith('amount-only'))
exp2 = f2['input']['expected']; eo2 = f2['expectedOutcome']
b2_payto_ok = t_to == exp2['payTo'].lower()
b2_amount_ok = t_amount == int(exp2['amount'])
out['amount-only'] = {
    'verdict': 'settled' if (b2_payto_ok and b2_amount_ok and rct['status'] == '0x1') else 'unsettled',
    'boundBy': 'amount-only',
    'amount': str(t_amount),
    'from': t_from,
    'to': t_to,
    'finalizedHeight': str(finalized),
}

# branch 1: authorization — amount + payTo + nonce + authorizer binding
f1 = next(x for x in d['fixtures'] if x['id'].endswith('bound-by-authorization'))
exp1 = f1['input']['expected']; eo1 = f1['expectedOutcome']
b1_all = (b2_payto_ok and b2_amount_ok
          and a_nonce == exp1['authorizationNonce']
          and a_authorizer == exp1['payer'].lower()
          and int(auth['logIndex'], 16) == int(eo1['authorizationUsedLogIndex'], 16)
          and int(transfer['logIndex'], 16) == int(eo1['transferLogIndex'], 16))
out['authorization'] = {
    'verdict': 'settled' if (b1_all and rct['status'] == '0x1') else 'unsettled',
    'boundBy': 'authorization',
    'authorizationUsedLogIndex': auth['logIndex'],
    'transferLogIndex': transfer['logIndex'],
    'amount': str(t_amount),
    'from': t_from,
    'to': t_to,
    'finalizedHeight': str(finalized),
}

# --- compare against declared expectedOutcome ---
def cmp(eo, got):
    diffs = []
    for k, v in eo.items():
        g = got.get(k)
        if g is None: continue
        if str(g).lower() != str(v).lower():
            diffs.append((k, v, g))
    return diffs

d1 = cmp(eo1, out['authorization'])
d2 = cmp(eo2, out['amount-only'])

print('== stdlib-only offline replay of conformance-v0.1.0 ==')
print('provenance checks:', sum(1 for _, ok, _ in checks if ok), '/', len(checks), 'PASS')
for name, ok, det in checks:
    print('  ', 'PASS' if ok else 'FAIL', name, det)
print('reconstructed transfer: from', t_from, '-> to', t_to, 'amount', t_amount)
print('reconstructed authUsed: authorizer', a_authorizer, 'nonce', a_nonce[:20] + '...')
print()
print('branch authorization : rebuilt', json.dumps(out['authorization'], sort_keys=True))
print('  vs expectedOutcome:', 'MATCH' if not d1 else f'DIFF {d1}')
print('branch amount-only   : rebuilt', json.dumps(out['amount-only'], sort_keys=True))
print('  vs expectedOutcome:', 'MATCH' if not d2 else f'DIFF {d2}')
print()
print('RESULT:', '2/2 branches MATCH + provenance PASS' if (not d1 and not d2 and all(ok for _, ok, _ in checks)) else 'MISMATCH/FAIL — do not register')
blob = json.dumps({'out': out, 'checks': [c[0] for c in checks]}, sort_keys=True).encode()
print('run-digest sha256:', hashlib.sha256(blob).hexdigest())
