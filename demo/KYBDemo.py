from idanalyzer2 import *
import traceback
import json

try:
    k = KYB('CBoQpSfkRcPvUhstucIPfiGNLPVuwB23')
    k.throwApiException(True)

    # Verify a business from its registration/incorporation document: extract
    # details, check official company registries, screen against sanctions/PEP,
    # and return directors/owners to verify.
    resp = k.verify(document="registration.jpg")
    with open('kybVerify.json', 'w') as f:
        f.write(json.dumps(resp, indent=4))

    # Or verify from known business details.
    resp2 = k.verify(legalName="ACME CORPORATION", registrationNumber="12345678", country="US")
    with open('kybVerifyDetails.json', 'w') as f:
        f.write(json.dumps(resp2, indent=4))
except APIError as e:
    print(traceback.format_exc())
    print(e.args[0])
except InvalidArgumentException as e:
    print(traceback.format_exc())
    print(e.args[0])
except Exception as e:
    print(traceback.format_exc())
    print(e.args[0])
