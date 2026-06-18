from idanalyzer2 import *
import traceback
import json

try:
    k = KYB('CBoQpSfkRcPvUhstucIPfiGNLPVuwB23')
    k.throwApiException(True)

    # Verify a business from its registration/incorporation document. A document
    # is required; an optional profile selects the KYC profile. The service
    # extracts the company details, checks official company registries, screens
    # against sanctions/PEP, and returns directors/owners to verify.
    resp = k.verify(document="registration.jpg")
    with open('kybVerify.json', 'w') as f:
        f.write(json.dumps(resp, indent=4))

    # Optionally apply a KYC profile.
    resp2 = k.verify(document="registration.jpg", profile="YOUR_PROFILE_ID")
    with open('kybVerifyProfile.json', 'w') as f:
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
