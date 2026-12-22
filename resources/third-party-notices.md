# Artwork and third-party notices

The bundled Nextcloud theme background (`background.jpg`) and fledglet
terminal bird are © 2026 Gibran Khan and distributed under the project's
[BSD 3-Clause licence](../LICENSE).
The Sylve and FreeBSD logos belong to their respective projects and are
not included. No endorsement or trademark licence is implied.

## Nextcloud Nginx

`templates/nextcloud/nginx-app.conf` adapts the Nextcloud
[Nginx root installation sample](https://github.com/nextcloud/documentation/blob/1b73b905b60937c9bd85feaab8bb313f52e017d9/admin_manual/installation/nginx-root.conf.sample)
from the Nextcloud Server Administration Manual, © 2016–2026 Nextcloud
GmbH and Nextcloud contributors,
[CC BY 3.0 Unported](https://creativecommons.org/licenses/by/3.0/).
fledglet modified the sample for its FreeBSD paths, selected TLS and
PHP-FPM settings, and separately rendered integration routes.

## Native ONLYOFFICE Docs package

The public Apache and Nginx document proxy routes are fledglet code.
The FreeBSD jail worker separately obtains ONLYOFFICE Docs from FreeBSD
packages and configures the installed service locally. This uses files
from the [ONLYOFFICE Document Server package](https://github.com/ONLYOFFICE/document-server-package),
© 2009–2026 Ascensio System SIA, and the FreeBSD port. No upstream
ONLYOFFICE web server configuration or vendor build is bundled.
The [ONLYOFFICE licence text](onlyoffice-license.txt) is retained for
reference, including the package's additional terms. Refer to the actual
installed package and its licence and source when operating or distributing
it; the fledglet BSD 3-Clause licence does not cover that package.

## bsddialog

`ui/brand.theme` recolours the flat preset in FreeBSD 15.1's
[bsddialog 1.0.5](https://github.com/freebsd/freebsd-src/tree/96841ea08dcfa84b954a32dc5ae1a26c28966cf4/contrib/bsddialog).

BSD 2-Clause License

Copyright (c) 2021-2025, Alfonso Sabato Siciliano

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

* Redistributions of source code must retain the above copyright notice, this
  list of conditions and the following disclaimer.

* Redistributions in binary form must reproduce the above copyright notice,
  this list of conditions and the following disclaimer in the documentation
  and/or other materials provided with the distribution.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE
FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
