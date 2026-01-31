# VulnScope Scan Report

## Target

https://testphp.vulnweb.com/listproducts.php?cat=1

## Summary

- Total Findings: 7

## Findings

### 1. Reflected XSS (Event Handler)

- **Severity:** Medium

- **Parameter:** cat

- **Payload:** `"><img src=x onerror=alert(1)>`

- **URL:** http://testphp.vulnweb.com/listproducts.php?cat=%22%3E%3Cimg+src%3Dx+onerror%3Dalert%281%29%3E


### 2. HTML Injection

- **Severity:** Low

- **Parameter:** cat

- **Payload:** `<b>VULNSCOPE</b>`

- **URL:** http://testphp.vulnweb.com/listproducts.php?cat=%3Cb%3EVULNSCOPE%3C%2Fb%3E


### 3. Missing Security Header

- **Severity:** High

- **Missing Header:** Content-Security-Policy

- **URL:** http://testphp.vulnweb.com/listproducts.php?cat=1


### 4. Missing Security Header

- **Severity:** Medium

- **Missing Header:** X-Frame-Options

- **URL:** http://testphp.vulnweb.com/listproducts.php?cat=1


### 5. Missing Security Header

- **Severity:** Low

- **Missing Header:** X-Content-Type-Options

- **URL:** http://testphp.vulnweb.com/listproducts.php?cat=1


### 6. Missing Security Header

- **Severity:** Low

- **Missing Header:** Referrer-Policy

- **URL:** http://testphp.vulnweb.com/listproducts.php?cat=1


### 7. Missing Security Header

- **Severity:** Medium

- **Missing Header:** Strict-Transport-Security

- **URL:** http://testphp.vulnweb.com/listproducts.php?cat=1

