# HP Embedded Web Server deploy plugin

HP EWS credentials and an HTTPS management URL are required. The plugin uploads a password-protected PKCS#12 bundle using HTTP Basic authentication and the firmware’s Install Certificate endpoint. It generates a fresh bundle password when the workflow does not supply one.

[Product documentation](https://support.hp.com/ph-en/document/ish_4629366-5428336-16) · [acme.sh deployment script](https://github.com/acmesh-official/acme.sh/blob/3f3e0b45fe322fe075e1bf3608d039ce445b88a9/deploy/hp_ews.sh) · [Logo source](https://www.hp.com/us-en/home.html)
