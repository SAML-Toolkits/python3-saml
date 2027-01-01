from pathlib import Path

from lxml import etree

from onelogin.saml2.utils import OneLogin_Saml2_Utils


MD = "urn:oasis:names:tc:SAML:2.0:metadata"
DS = "http://www.w3.org/2000/09/xmldsig#"


def test_metadata_signature_must_cover_document_root():
    cert_dir = Path(__file__).parent / "data" / "customPath" / "certs"
    cert = (cert_dir / "metadata.crt").read_text()
    key = (cert_dir / "metadata.key").read_text()
    descriptor = etree.Element("{%s}EntityDescriptor" % MD, nsmap={"md": MD})
    descriptor.set("ID", "signed-child")
    descriptor.set("entityID", "https://example.invalid/signed")
    signed = etree.fromstring(OneLogin_Saml2_Utils.add_sign(etree.tostring(descriptor), key, cert))
    assert OneLogin_Saml2_Utils.validate_metadata_sign(etree.tostring(signed), cert) is True

    # Move the existing valid signature onto an unsigned group root. Its
    # Reference still points only at the original signed child descriptor.
    signature = signed.find("{%s}Signature" % DS)
    signed.remove(signature)
    group = etree.Element("{%s}EntitiesDescriptor" % MD, nsmap={"md": MD, "ds": DS})
    group.set("ID", "unsigned-group")
    group.append(signature)
    group.append(signed)
    other = etree.SubElement(group, "{%s}EntityDescriptor" % MD)
    other.set("entityID", "https://example.invalid/unsigned")

    assert OneLogin_Saml2_Utils.validate_metadata_sign(etree.tostring(group), cert) is False
