from types import MappingProxyType


PROFILE = MappingProxyType({
    "name": "alpha-beta",
    "version": "1",
    "repoRemotes": (
        ("https://gitlab.example.com/products/alpha/alpha_ci.git", "alpha"),
        ("https://gitlab.example.com/products/beta/beta_ci.git", "beta"),
    ),
    "workspaceRepositories": (("alpha_ci", "alpha"), ("beta_ci", "beta")),
    "jenkinsOrigins": ("https://jenkins.example.com",),
    "jobPrefixes": (("ALPHA/", "alpha"), ("BETA/", "beta")),
    "redactionKeys": (
        "jenkinsApiToken", "gitlabToken", "credentialsIdValue",
    ),
})
