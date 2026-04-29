# Raport Proiect: Break the Login – Atacarea și securizarea autentificării

**Student:** Bot George
**Curs:** Dezvoltarea Aplicațiilor Software Securizate
**Proiect:** AuthX

---

## 1. Structura Proiectului (Cod Sursă)

Aplicația a fost dezvoltată folosind Python Flask și SQLite. Sunt disponibile două versiuni:
- `app_vulnerable.py`: Versiunea inițială care conține vulnerabilitățile descrise în cerințe. (Rulează pe portul 5000)
- `app_secure.py`: Versiunea securizată în care au fost implementate controalele de securitate. (Rulează pe portul 5001)
- `init_db.py`: Script pentru inițializarea bazei de date.
- `templates/`: Fișierele HTML utilizate de ambele versiuni.

---

## 2. Raport de Securitate (Mini Pentest)

### 2.1. Password Policy Slab (Cerința 4.1)
- **Descriere:** Versiunea V1 acceptă orice parolă, oricât de scurtă sau simplă.
- **PoC:** Crearea unui cont cu parola "1".
- **Impact:** Conturile sunt ușor de spart prin atacuri de tip brute-force sau dictionary.
- **Fix Implementat:** În `app_secure.py`, funcția `validate_password_complexity` impune minim 8 caractere, o cifră și o literă mare.
- **Re-test:** Încercarea de a înregistra un cont cu "123" returnează eroare de validare.

> **[NOTĂ FOTO]:** Fă un screenshot la formularul de înregistrare din `app_vulnerable.py` cu o parolă de un singur caracter reușită, și unul din `app_secure.py` unde apare mesajul de eroare pentru parola slabă.

---

### 2.2. Stocare nesigură a parolelor (Cerința 4.2)
- **Descriere:** În V1, parolele sunt stocate folosind MD5, un algoritm de hashing depășit și rapid, fără salt.
- **PoC:** Vizualizarea bazei de date `authx.db` (tabelul `users`) unde hash-urile sunt vizibile și pot fi decriptate rapid online.
- **Impact:** În cazul unei scurgeri de date, parolele utilizatorilor pot fi recuperate rapid.
- **Fix Implementat:** În `app_secure.py`, se folosește librăria `bcrypt` cu salt generat automat pentru fiecare parolă.
- **Re-test:** Verificarea tabelului `users` după înregistrarea în V2 arată hash-uri care încep cu `$2b$`.

> **[NOTĂ FOTO]:** Fă un screenshot la baza de date (poți folosi o extensie de VS Code pentru SQLite sau comanda `sqlite3 authx.db "select * from users;"`) unde să se vadă diferența între hash-urile MD5 (scurte) și cele BCrypt (lungi).

---

### 2.3. Lipsă Rate Limiting / Brute Force (Cerința 4.3)
- **Descriere:** V1 permite încercări nelimitate de autentificare.
- **PoC:** Rularea unui script de brute-force sau introducerea manuală a parolelor de mai multe ori.
- **Impact:** Atacatorul poate ghici parola prin încercări repetate.
- **Fix Implementat:** Blocarea contului (`locked_until`) după 5 încercări eșuate pentru o perioadă de 15 minute.
- **Re-test:** După 5 încercări greșite în V2, contul nu mai permite logarea chiar dacă parola corectă este introdusă ulterior (până la expirarea timpului).

> **[NOTĂ FOTO]:** Fă un screenshot după 5 încercări eșuate în `app_secure.py` unde să se vadă mesajul generic de eroare.

---

### 2.4. User Enumeration (Cerința 4.4)
- **Descriere:** V1 returnează mesaje diferite: "Invalid user" vs "Invalid password".
- **PoC:** Introducerea unui email inexistent vs un email existent cu parolă greșită.
- **Impact:** Un atacator poate confirma dacă un anumit email are cont în aplicație.
- **Fix Implementat:** Mesaj generic: "Invalid credentials or account locked." și adăugarea unui mic delay artificial.
- **Re-test:** Ambele scenarii (user valid/invalid) produc exact același răspuns în UI.

> **[NOTĂ FOTO]:** Fă screenshot-uri comparative între mesajele din V1 (care sunt diferite) și mesajele din V2 (care sunt identice).

---

### 2.5. Gestionare nesigură a sesiunilor (Cerința 4.5)
- **Descriere:** V1 folosește ID-ul utilizatorului direct în cookie, fără protecții `HttpOnly` sau `SameSite`. Logout-ul nu invalidează sesiunea pe server.
- **PoC:** Modificarea manuală a cookie-ului `user_id` în browser pentru a prelua identitatea altui utilizator.
- **Impact:** Session Hijacking și Session Fixation.
- **Fix Implementat:** Utilizarea unui `session_token` aleator, stocat în DB, cu atribute `HttpOnly`, `SameSite=Lax` și invalidare totală la logout.
- **Re-test:** După logout în V2, token-ul din DB devine NULL, deci vechiul cookie nu mai poate fi folosit.

> **[NOTĂ FOTO]:** Deschide Inspect Element -> Application -> Cookies. Fă screenshot la cookie-ul din V1 (unde se vede `user_id=1`) și la cel din V2 (unde se vede un string lung și securizat, cu bifa la HttpOnly).

---

### 2.6. Resetare parolă nesigură (Cerința 4.6)
- **Descriere:** În V1, token-ul de resetare este previzibil (MD5 din email) și nu expiră niciodată, putând fi refolosit.
- **PoC:** Generarea token-ului prin `md5("email@domain.com")` fără a cere efectiv resetarea, sau refolosirea unui link de resetare deja utilizat.
- **Impact:** Un atacator poate reseta parola oricărui utilizator dacă îi știe emailul.
- **Fix Implementat:** Token aleator securizat, timp de expirare de 15 minute și invalidare imediată după prima utilizare reușită.
- **Re-test:** Încercarea de a accesa link-ul de resetare a doua oară returnează "Invalid or expired token".

> **[NOTĂ FOTO]:** Fă screenshot la link-ul afișat în consolă/UI în V2 și apoi screenshot la eroarea primită când încerci să refolosești acel link.

---

## 3. Dovezi Practice (Capturi de Ecran Suplimentare)

> **[NOTĂ FOTO]:** Aici poți pune capturi din Burp Suite sau Postman care să arate Request-ul și Response-ul pentru un Login reușit și unul eșuat în varianta securizată.
> - **Screenshot 1:** Request POST la `/login` în Burp Suite.
> - **Screenshot 2:** Response de la server unde se vede header-ul `Set-Cookie` cu parametrii de securitate.
> - **Screenshot 3:** Exemplu de input malițios testat (ex: încercare de SQL Injection în câmpul de email, care e blocată de interogările parametrizate folosite).

---
**Sfârșit Raport**
