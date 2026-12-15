ALTER TABLE agent_software_packages
    DROP CONSTRAINT agent_software_packages_signature_check,
    ADD CONSTRAINT agent_software_packages_signature_check
        CHECK (signature IN ('verified','unsigned','signer_untrusted','tsa_untrusted','signer_and_tsa_untrusted'));
