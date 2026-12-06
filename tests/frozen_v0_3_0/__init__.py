"""The verification code of sm-oversight 0.3.0, frozen: the "old verifier".

These modules are byte-for-byte copies of ``sm_oversight/{context,exact,quorum,
verify,wire}.py`` at commit 0401c45 (0.3.0, the last release without
post-quantum support). Do not edit them. The post-quantum tests run the stored
hybrid vectors through this code to prove what a verifier that has never heard
of the post-quantum container decides about them.
"""
