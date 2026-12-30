"""Deliberate faults in the channel to the identity provider (SR-014, ADR-064), for mutate_module.py.

  JAVA_HOME=JDK25 python3 tools/mutation/mutate_module.py platform/security-baseline tools/mutation/identity_provider_channel.py

Every client of the identity provider is made here, so a redirect is refused here and nowhere else.
"""
FAST = ["io.identivyr.platform.security.IdentityProviderChannelTest"]
SLOW = []
C, K = "IdentityProviderChannel.java", "killed"

FAULTS = [
    ("a redirect is followed", C, "followRedirects(HttpClient.Redirect.NEVER)", "followRedirects(HttpClient.Redirect.ALWAYS)", K),
    ("a redirect is followed for the keys", C, "setInstanceFollowRedirects(false)", "setInstanceFollowRedirects(true)", K),
]
