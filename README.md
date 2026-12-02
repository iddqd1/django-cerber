# Django Cerber

<p align="center">
  <a href="https://github.com/iddqd1/django-cerber/actions/workflows/ci.yml?query=branch%3Amain">
    <img src="https://img.shields.io/github/actions/workflow/status/iddqd1/django-cerber/ci.yml?branch=main&label=CI&logo=github&style=flat-square" alt="CI Status" >
  </a>
  <a href="https://django-cerber.readthedocs.io">
    <img src="https://img.shields.io/readthedocs/django-cerber.svg?logo=read-the-docs&logoColor=fff&style=flat-square" alt="Documentation Status">
  </a>
  <a href="https://codecov.io/gh/iddqd1/django-cerber">
    <img src="https://img.shields.io/codecov/c/github/iddqd1/django-cerber.svg?logo=codecov&logoColor=fff&style=flat-square" alt="Test coverage percentage">
  </a>
</p>
<p align="center">
  <a href="https://github.com/astral-sh/uv">
    <img src="https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/astral-sh/uv/main/assets/badge/v0.json" alt="uv">
  </a>
  <a href="https://github.com/astral-sh/ruff">
    <img src="https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/astral-sh/ruff/main/assets/badge/v2.json" alt="Ruff">
  </a>
  <a href="https://github.com/j178/prek">
    <img src="https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/j178/prek/master/docs/assets/badge-v0.json" alt="prek">
  </a>
</p>
<p align="center">
  <a href="https://pypi.org/project/django-cerber/">
    <img src="https://img.shields.io/pypi/v/django-cerber.svg?logo=python&logoColor=fff&style=flat-square" alt="PyPI Version">
  </a>
  <img src="https://img.shields.io/pypi/pyversions/django-cerber.svg?style=flat-square&logo=python&amp;logoColor=fff" alt="Supported Python versions">
  <img src="https://img.shields.io/pypi/l/django-cerber.svg?style=flat-square" alt="License">
</p>

---

**Documentation**: <a href="https://django-cerber.readthedocs.io" target="_blank">https://django-cerber.readthedocs.io </a>

**Source Code**: <a href="https://github.com/iddqd1/django-cerber" target="_blank">https://github.com/iddqd1/django-cerber </a>

---

Login anomaly detection for Django: country changes, Tor and session revocation.

## Installation

Install this via pip (or your favourite package manager):

`pip install django-cerber`

Add the app to your `INSTALLED_APPS`:

```python
INSTALLED_APPS = [
    # ...
    "django_cerber",
]
```

## Contributors ✨

Thanks goes to these wonderful people ([emoji key](https://allcontributors.org/docs/en/emoji-key)):

<!-- prettier-ignore-start -->
<!-- ALL-CONTRIBUTORS-LIST:START - Do not remove or modify this section -->
<!-- prettier-ignore-start -->
<!-- markdownlint-disable -->
<table>
  <tbody>
    <tr>
      <td align="center" valign="top" width="14.28%"><a href="https://github.com/iddqd1"><img src="https://avatars.githubusercontent.com/u/472451?v=4&size=80" width="80px" height="80px" alt="Tomasz Drobiszewski"/><br /><sub><b>Tomasz Drobiszewski</b></sub></a><br /><a href="https://github.com/iddqd1/django-cerber/commits?author=iddqd1" title="Code">💻</a> <a href="https://github.com/iddqd1/django-cerber/commits?author=iddqd1" title="Documentation">📖</a> <a href="#ideas-iddqd1" title="Ideas, Planning, & Feedback">🤔</a> <a href="#maintenance-iddqd1" title="Maintenance">🚧</a> <a href="https://github.com/iddqd1/django-cerber/commits?author=iddqd1" title="Tests">⚠️</a></td>
    </tr>
  </tbody>
</table>

<!-- markdownlint-restore -->
<!-- prettier-ignore-end -->

<!-- ALL-CONTRIBUTORS-LIST:END -->
<!-- prettier-ignore-end -->

This project follows the [all-contributors](https://github.com/all-contributors/all-contributors) specification. Contributions of any kind welcome!

## Credits

[![Copier](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/copier-org/copier/master/img/badge/badge-grayscale-inverted-border-orange.json)](https://github.com/copier-org/copier)

This package was created with
[Copier](https://copier.readthedocs.io/) and the
[browniebroke/pypackage-template](https://github.com/browniebroke/pypackage-template)
project template.
