import csv
from reportlab.lib.pagesizes import letter
from reportlab.pdfgen import canvas
import smtplib
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from email.mime.base import MIMEBase
from email import encoders
import os

# --- CSV Report ---

def create_csv_report(filename, log_entries):
    """Generates an authorized security log report in CSV format."""
    try:
        with open(filename, 'w', newline='') as f:
            writer = csv.writer(f)
            writer.writerow(['Timestamp', 'Target', 'Protocol', 'Status', 'Message'])
            for entry in log_entries:
                writer.writerow(entry)
        print(f"CSV Report saved to {filename}")
    except Exception as e:
        print(f"Error writing CSV report: {e}")

# --- PDF Report ---

def create_pdf_report(filename, log_entries):
    """Generates an authorized security log report in PDF format."""
    try:
        c = canvas.Canvas(filename, pagesize=letter)
        y_position = 750
        
        c.drawString(50, y_position, "Advanced Brut3Zero Simulation Tool - report")
        c.drawString(50, y_position - 20, "="*100)
        y_position -= 40

        # Headers
        c.drawString(50, y_position, "Timestamp | Target | Protocol | Status | Message")
        y_position -= 15

        # Content
        for entry in log_entries:
            if y_position < 50: 
                c.showPage()
                y_position = 750
            
            line = " | ".join(map(str, entry))
            c.drawString(50, y_position, line)
            y_position -= 15
        
        c.save()
        print(f"PDF Report saved to {filename}")
    except Exception as e:
        print(f"Error writing PDF report: {e}")

# --- Email Report ---

def send_email_report(smtp_server, smtp_port, sender_email, password, recipient_email, subject, attachment_path, log_func):
    """
    Connects to an SMTP server, attaches the report, and sends it to the recipient.
    """
    
    msg = MIMEMultipart()
    msg['From'] = sender_email
    msg['To'] = recipient_email
    msg['Subject'] = subject
    
    # Body of the email
    body = f"Attached is the report for the ethical security audit conducted against target {subject.split(' - ')[1]}. The full log is included in the attachment."
    msg.attach(MIMEText(body, 'plain'))
    
    # Attach the file
    try:
        with open(attachment_path, 'rb') as attachment:
            part = MIMEBase('application', 'octet-stream')
            part.set_payload(attachment.read())
        
        encoders.encode_base64(part)
        part.add_header('Content-Disposition', f"attachment; filename= {os.path.basename(attachment_path)}")
        msg.attach(part)
    except FileNotFoundError:
        log_func(f"[-] Attachment file not found: {attachment_path}")
        raise

    # Connect to SMTP server
    try:
        smtp_port_int = int(smtp_port)
        
        # Use SMTP_SSL for port 465, or SMTP for 587 (with starttls)
        if smtp_port_int == 465:
            server = smtplib.SMTP_SSL(smtp_server, smtp_port_int, timeout=10)
        else:
            server = smtplib.SMTP(smtp_server, smtp_port_int, timeout=10)
            if smtp_port_int != 25: 
                server.starttls() 
        
        server.login(sender_email, password)
        server.sendmail(sender_email, recipient_email, msg.as_string())
        server.quit()

    except smtplib.SMTPAuthenticationError as e:
        log_func("[-] SMTP Authentication Failed. Check your sender email and password/App Password.")
        raise e
    except Exception as e:
        log_func(f"[-] SMTP Connection Error: {e}")
        raise e