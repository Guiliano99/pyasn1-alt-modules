#
# This file is part of pyasn1-alt-modules software.
#
# Created by Russ Housley
# Copyright (c) 2019-2026, Vigil Security, LLC
# License: http://vigilsec.com/pyasn1-alt-modules-license.txt
#
import sys
import unittest

from pyasn1.codec.der import decoder as der_decoder
from pyasn1.codec.der import encoder as der_encoder
from pyasn1.type import univ

from pyasn1_alt_modules import pem
from pyasn1_alt_modules import rfc5280
from pyasn1_alt_modules import rfc5753
from pyasn1_alt_modules import rfc8418


class KeyAgreeAlgTestCase(unittest.TestCase):
    key_agree_alg_id_pem_text = "MBoGCyqGSIb3DQEJEAMUMAsGCWCGSAFlAwQBLQ=="

    def setUp(self):
        self.asn1Spec = rfc5280.AlgorithmIdentifier()

    def testDerCodec(self):
        substrate = pem.readBase64fromText(self.key_agree_alg_id_pem_text)
        asn1Object, rest = der_decoder.decode(
            substrate, asn1Spec=self.asn1Spec)

        self.assertFalse(rest)
        self.assertTrue(asn1Object.prettyPrint())
        self.assertEqual(
            rfc8418.dhSinglePass_stdDH_hkdf_sha384_scheme,
            asn1Object['algorithm'])
        self.assertTrue(asn1Object['parameters'].isValue)
        self.assertEqual(substrate, der_encoder.encode(asn1Object))


class KdfSchemeOidTestCase(unittest.TestCase):
    # RFC 8418, Section 7: { secg-scheme 11 1 }, { secg-scheme 11 2 }, and
    # { secg-scheme 11 3 }, where secg-scheme is 1.3.132.1

    def testOids(self):
        for name, oid in (
                ('dhSinglePass_stdDH_sha256kdf_scheme', '1.3.132.1.11.1'),
                ('dhSinglePass_stdDH_sha384kdf_scheme', '1.3.132.1.11.2'),
                ('dhSinglePass_stdDH_sha512kdf_scheme', '1.3.132.1.11.3')):
            with self.subTest(name=name):
                self.assertEqual(univ.ObjectIdentifier(oid),
                                 getattr(rfc8418, name))
                self.assertEqual(getattr(rfc5753, name),
                                 getattr(rfc8418, name))


class SMIMECapabilitiesTestCase(unittest.TestCase):
    # RFC 8418, Section 8: ECDH with ANSI-X9.63-KDF and AES-128/AES-256 key wrap

    smime_caps_hex = (
        ('30 15 06 06 2B 81 04 01 0B 01 30 0B 06 09 60 86 48 01 65 03 04 '
         '01 05',
         rfc8418.dhSinglePass_stdDH_sha256kdf_scheme),
        ('30 15 06 06 2B 81 04 01 0B 02 30 0B 06 09 60 86 48 01 65 03 04 '
         '01 05',
         rfc8418.dhSinglePass_stdDH_sha384kdf_scheme),
        ('30 15 06 06 2B 81 04 01 0B 03 30 0B 06 09 60 86 48 01 65 03 04 '
         '01 05',
         rfc8418.dhSinglePass_stdDH_sha512kdf_scheme),
        ('30 15 06 06 2B 81 04 01 0B 01 30 0B 06 09 60 86 48 01 65 03 04 '
         '01 2D',
         rfc8418.dhSinglePass_stdDH_sha256kdf_scheme),
        ('30 15 06 06 2B 81 04 01 0B 02 30 0B 06 09 60 86 48 01 65 03 04 '
         '01 2D',
         rfc8418.dhSinglePass_stdDH_sha384kdf_scheme),
        ('30 15 06 06 2B 81 04 01 0B 03 30 0B 06 09 60 86 48 01 65 03 04 '
         '01 2D',
         rfc8418.dhSinglePass_stdDH_sha512kdf_scheme),
    )

    def testDerCodec(self):
        for cap_hex, oid in self.smime_caps_hex:
            with self.subTest(cap=cap_hex):
                substrate = bytes.fromhex(cap_hex.replace(' ', ''))
                asn1Object, rest = der_decoder.decode(
                    substrate, asn1Spec=rfc5280.AlgorithmIdentifier())

                self.assertFalse(rest)
                self.assertTrue(asn1Object.prettyPrint())
                self.assertEqual(oid, asn1Object['algorithm'])
                self.assertEqual(substrate, der_encoder.encode(asn1Object))


suite = unittest.TestLoader().loadTestsFromModule(sys.modules[__name__])

if __name__ == '__main__':
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    sys.exit(not result.wasSuccessful())
