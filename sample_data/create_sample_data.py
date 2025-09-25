
import csv, os
os.makedirs('data/raw', exist_ok=True)

phish = [
    ("http://192.168.0.1/verify/login.php","1"),
    ("http://secure-login.example.com/account/verify","1"),
    ("https://google.com","0"),
    ("https://github.com","0")
]
with open('data/raw/phishing_urls.csv','w',newline='') as f:
    writer = csv.writer(f)
    writer.writerow(['url','label'])
    writer.writerows(phish)

emails = [
    ("From: bank@fakebank.com\nSubject: Urgent! Verify your account\n\nDear user, click http://192.168.0.1/login to verify.","1"),
    ("From: friend@example.com\nSubject: Party tonight\n\nHey, see you at 8!","0"),
]
with open('data/raw/emails.csv','w',newline='') as f:
    writer = csv.writer(f)
    writer.writerow(['email_text','label'])
    writer.writerows(emails)

print('Sample data written to data/raw/')
