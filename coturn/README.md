# TURN خاص مجاني — coturn على Oracle Cloud Always Free (0 جنيه للأبد)

المشكلة: مكالمات WebRTC ممكن تفشل لو الطرفين على شبكات صارمة (NAT متماثل)،
لأن الصوت/الفيديو محتاج سيرفر TURN يمرّر الوسائط. شاتلي بيستخدم افتراضيًا
سيرفر TURN عام مجاني مشترك (OpenRelay) — شغال، بس مشترك مع الكل وممكن يبقى
بطيء أو محظور. الحل المجاني الدائم: تشغّل سيرفر TURN بتاعك على VM مجانية
للأبد من Oracle Cloud.

## ليه Oracle؟

- باقة **Always Free** (للأبد، من غير كارت مدفوع بعد التجربة): VM بذاكرة
  1GB و2 معالج Ampere ARM (أو 1 معالج AMD)، و10GB قرص، و10TB خروج شهريًا —
  كفاية جدًا لسيرفر TURN صغير.
- مفيش مدة تجريبية بتنتهي على الـ Always Free نفسها (حساب Oracle بيطلب
  كارت للتأكيد بس، ومش بيسحب منه على موارد Always Free).

## الخطوات (مرة واحدة، مجانًا)

1. اعمل حساب Oracle Cloud (https://www.oracle.com/cloud/free/) وفعّل
   الـ Always Free.
2. من Console: **Compute → Instances → Create Instance**، اختار:
   - الصورة: Ubuntu 22.04 أو 24.04.
   - الشكل: `VM.Standard.A1.Flex` (Ampere ARM، مجاني) — 1 OCPU و1GB ذاكرة.
   - الشبكة: خلّي الـ VCN الافتراضي، وعلّم على Public IP.
   - مفاتيح SSH: ارفع مفتاحك أو اعمل واحد جديد وحمّله.
3. افتح البورتات في الـ VCN: **Networking → Virtual Cloud Networks →
   Security Lists** (أو Network Security Group) — ضيف Ingress Rules من
   `0.0.0.0/0`:
   - `3478` TCP + UDP (TURN)
   - `5349` TCP + UDP (TURNS)
   - `49152-65535` UDP (نطاق الريلاي)
4. اتصل بالـ VM بالـ SSH، وانسخ الملفين دول:
   - `coturn/setup-oracle-free.sh` و `coturn/turnserver.conf`
   - أو انسخ السكربت بس — هو بيكتب ملف الإعدادات بنفسه.
5. شغّل: `sudo bash setup-oracle-free.sh` — هيطلب اسم مستخدم وباسورد
   للـ TURN، وهيطبع في الآخر 3 قيم.
6. في Render: افتح خدمة Chatly → **Environment** → ضيف:
   - `TURN_URL=turn:<PUBLIC_IP>:3478`
   - `TURN_USER=<الاسم اللي اخترته>`
   - `TURN_PASS=<الباسورد اللي اخترته>`
7. اعمل **Manual Deploy** في Render. السيرفر هيستخدم TURN بتاعك بدل
   OpenRelay في كل المكالمات الجديدة.

## التحقق

- على الـ VM: `systemctl status coturn` لازم تبقى `active (running)`،
  و`ss -tulpn | grep 3478` يظهر البورت مفتوح.
- من جهازك: `curl -v telnet://<PUBLIC_IP>:3478` أو جرّب مكالمة بين
  موبايل على بيانات وواي فاي — لو اشتغلت، الـ TURN بتاعك شغال.
- لو المكالمة لسه بتفشل، راجع: (أ) بورتات الـ VCN في خطوة 3، (ب) الـ UFW
  على الـ VM (`sudo ufw status`)، (ج) إن القيم التلاتة في Render صحيحة.

## ملحوظات

- الباسورد اللي في `turnserver.conf` لازم يكون قوي، ومتشاركوش — أي حد
  يعرفه يقدر يمرّر ترافيك من سيرفرك.
- الإعداد ده بيستخدم `turn:` (من غير تشفير) — كفاية للتجربة والاستخدام
  العادي. لو عايز `turns:` (مشفر) لازم شهادة TLS ودومين، ودي خطوة
  متقدمة مش لازمة عشان المكالمات تشتغل.
- لو مش عايز تعمل VM أصلًا: سيب الإعدادات زي ما هي، OpenRelay المجاني
  هيفضل شغال كبديل.
