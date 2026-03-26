# Linux System Hardening — SELinux Mandatory Access Control

Hardened an Apache web server on Fedora using **SELinux enforcing mode**, 
working through real-world policy conflicts that arise when moving an 
application outside its default configuration. Covers custom port bindings, 
TLS certificate context labeling, file context enforcement, and role 
transitions via sudo.

## Overview

SELinux (Security-Enhanced Linux) implements **mandatory access control** 
(MAC) at the kernel level — every process and file carries a security 
context, and the policy engine enforces what each can do regardless of 
standard Unix permissions. This project simulates common production 
scenarios where SELinux blocks legitimate configuration changes, requiring 
targeted policy modifications rather than disabling enforcement.

**Core concepts demonstrated:**
- SELinux enforcing mode with targeted policy
- Custom port binding via `semanage port` (extending `http_port_t`)
- TLS certificate and private key file context labeling
  (`cert_t` / `server_key_t`)
- AVC denial analysis and resolution (`audit2allow`, `ausearch`)
- File context restoration with `restorecon`
- SELinux user mapping and role assignment (`semanage login`)
- sudo-triggered role transition (`staff_r` → `webadm_r`)
- SELinux booleans for Apache userdir access
  (`httpd_enable_homedirs`)
- firewalld integration alongside SELinux policy changes

## Environment

- **OS:** Fedora 37+ (SELinux enforcing, targeted policy)
- **Services:** Apache httpd, mod_ssl, bind9 (firewalld active)
- **Tools:** semanage, restorecon, audit2allow, ausearch, sestatus,
  chcon, openssl, curl, netstat -Z

## Implementation

### Task 1 — Custom Port Binding

Apache was reconfigured to listen on a non-default port (`10xxx`, derived 
from NUID). SELinux immediately blocked the service restart — `httpd_t` 
is only permitted to bind ports explicitly listed under `http_port_t` in 
the targeted policy.
```bash
# Identify the policy violation
sudo ausearch -m avc -ts recent | grep httpd

# View currently allowed http ports
sudo semanage port -l | grep http_port_t

# Add custom port to SELinux policy
sudo semanage port -a -t http_port_t -p tcp 10668

# Open port in firewalld
sudo firewall-cmd --permanent --add-port=10668/tcp
sudo firewall-cmd --reload

# Verify
curl http://localhost:10668
```

The key insight: SELinux and firewalld are independent enforcement layers. 
Both must permit traffic — fixing one without the other still results in 
a blocked connection.

### Task 2 — TLS Certificate SELinux File Context

Generated a self-signed RSA certificate and configured Apache for HTTPS. 
SELinux enforces specific file contexts on key material — placing files in 
the wrong location or with the wrong label prevents `httpd_t` from reading 
them.
```bash
# Generate certificate (RSA-4096 / SHA-256)
openssl req -x509 -newkey rsa:4096 -sha256 -days 365 \
  -keyout /etc/pki/tls/private/michael.key \
  -out /etc/pki/tls/certs/michael.crt \
  -subj "/C=US/ST=MA/L=Boston/O=NEU/OU=Cybersecurity/CN=Michael Hughes"

# Verify SELinux contexts (must be cert_t / server_key_t)
ls -Z /etc/pki/tls/certs/michael.crt
ls -Z /etc/pki/tls/private/michael.key

# Restore correct context if needed
sudo restorecon -v /etc/pki/tls/certs/michael.crt
sudo restorecon -v /etc/pki/tls/private/michael.key
```

Files in `/etc/pki/tls/certs/` inherit `cert_t` and files in 
`/etc/pki/tls/private/` inherit `server_key_t` — both contexts are 
permitted for `httpd_t` by policy. Storing key material outside these 
paths requires manual context assignment.
```bash
# Verify HTTPS
curl -k https://localhost
```

### Task 3 — Web Content File Context

An `index.html` file was moved (`mv`) from the home directory into 
`/var/www/html/`. Despite correct Unix permissions, Apache returned 
`403 Forbidden` — the moved file retained its original SELinux context 
(`user_home_t`) rather than acquiring `httpd_sys_content_t`.
```bash
# Observe the AVC denial
sudo ausearch -m avc -ts recent | grep httpd

# Check the incorrect context on the moved file
ls -Z /var/www/html/index.html
# → user_home_t (wrong — inherited from home dir)

# Restore correct context
sudo restorecon -v /var/www/html/index.html
# → httpd_sys_content_t (correct)

curl http://localhost:10668    # ✅ 200 OK
```

This demonstrates a critical operational point: `cp` applies the 
destination directory's default context, while `mv` preserves the source 
context. In a hardened SELinux environment, `restorecon` is required after 
moving files.

### Task 4 — SELinux User Mapping & Role Transition

A second system user was created and mapped to the `cy5130_u` SELinux user, 
constraining their operations to policy-defined boundaries. A sudoers rule 
was added to allow a controlled role transition from `staff_r` to 
`webadm_r` when invoking `/bin/sh`.
```bash
# Map system user to SELinux user
sudo semanage login -a -s cy5130_u -r s0:c0.c1023 michael2

# Relabel home directory
sudo restorecon -RFv /home/michael2

# Sudoers rule for role transition
# TYPE=webadm_t ROLE=webadm_r /bin/sh

# Before sudo
$ id -Z
# cy5130_u:staff_r:staff_t:s0:c0.c1023

# After sudo /bin/sh
$ id -Z
# cy5130_u:webadm_r:webadm_t:s0:c0.c1023
```

### Task 5 — Apache Userdir with SELinux Booleans

Enabled Apache's `userdir` module to serve per-user content from 
`~/public_html`. Access was blocked by both a missing SELinux boolean 
and incorrect file context on the user directory.
```bash
# Edit userdir.conf to enable user directories
# UserDir public_html

# Set correct context on user public_html
chcon -t httpd_user_content_t /home/michael2/public_html/
chcon -t httpd_user_content_t /home/michael2/public_html/index.html

# Enable SELinux boolean to allow Apache to access home dirs
sudo setsebool -P httpd_enable_homedirs 1

# Verify
curl http://localhost:10668/~michael2/    # ✅ serves user page
```

## Key Takeaways

| Scenario | Root Cause | Fix |
|---|---|---|
| Custom port blocked | Port not in `http_port_t` | `semanage port -a` |
| TLS cert unreadable | Wrong file context | Store in `/etc/pki/tls/`, `restorecon` |
| Moved file → 403 | `mv` preserves source context | `restorecon` on destination |
| Userdir → 403 | Boolean disabled + wrong context | `setsebool` + `chcon` |

## Course Context

Completed as part of **CY 5130 — Computer System Security**  
Northeastern University, Khoury College of Computer Sciences  
MSCY Align Program
