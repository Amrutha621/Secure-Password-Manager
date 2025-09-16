from cryptography.fernet import Fernet
import os
import json
import re

# File to store encrypted passwords
PASSWORD_FILE = "passwords.json"

# Generate and save encryption key
def generate_key():
    if not os.path.exists("key.key"):
        key = Fernet.generate_key()
        with open("key.key", "wb") as key_file:
            key_file.write(key)
    else:
        with open("key.key", "rb") as key_file:
            key = key_file.read()
    return key

# Load the encryption key
def load_key():
    return generate_key()

# Check if the password is strong
def is_strong_password(password):
    return (
        len(password) >= 8 and
        re.search(r"[A-Z]", password) and
        re.search(r"[a-z]", password) and
        re.search(r"[0-9]", password) and
        re.search(r"[!@#$%^&*(),.?\":{}|<>]", password)
    )

# Save password securely
def save_password(service, username, password):
    key = load_key()
    cipher = Fernet(key)
    encrypted_password = cipher.encrypt(password.encode())

    data = {}

    if os.path.exists(PASSWORD_FILE):
        try:
            with open(PASSWORD_FILE, "r") as file:
                data = json.load(file)
        except (json.JSONDecodeError, ValueError):
            print("Error reading the password file or it's empty. Initializing with empty data.")
            data = {}

    if service not in data:
        data[service] = []

    data[service].append({"username": username, "password": encrypted_password.decode()})

    with open(PASSWORD_FILE, "w") as file:
        json.dump(data, file, indent=4)

    print(f"Password for {service} saved successfully!")

# Retrieve password securely
def retrieve_password(service):
    key = load_key()
    cipher = Fernet(key)

    if not os.path.exists(PASSWORD_FILE):
        print("No passwords saved yet!")
        return

    with open(PASSWORD_FILE, "r") as file:
        try:
            data = json.load(file)
        except json.JSONDecodeError:
            print("Error reading password file.")
            return

    if service in data:
        print(f"Found the following entries for service: {service}")
        for idx, entry in enumerate(data[service]):
            print(f"{idx + 1}. Username: {entry['username']}")

        try:
            choice = int(input(f"Select the number corresponding to the username you want (1-{len(data[service])}): "))
            if 1 <= choice <= len(data[service]):
                entry = data[service][choice - 1]
                decrypted_password = cipher.decrypt(entry["password"].encode()).decode()
                print(f"Service: {service}")
                print(f"Username: {entry['username']}")
                print(f"Password: {decrypted_password}")
            else:
                print("Invalid choice.")
        except ValueError:
            print("Invalid input. Please enter a valid number.")
    else:
        print(f"No password found for {service}.")

# Change password
def change_password(service, username):
    key = load_key()
    cipher = Fernet(key)

    if not os.path.exists(PASSWORD_FILE):
        print("No passwords saved yet!")
        return

    with open(PASSWORD_FILE, "r") as file:
        try:
            data = json.load(file)
        except json.JSONDecodeError:
            print("Error reading password file.")
            return

    if service in data:
        for entry in data[service]:
            if entry["username"] == username:
                current_password = input("Enter current password: ")
                decrypted_password = cipher.decrypt(entry["password"].encode()).decode()
                if current_password == decrypted_password:
                    while True:
                        new_password = input("Enter new password: ")
                        if is_strong_password(new_password):
                            entry["password"] = cipher.encrypt(new_password.encode()).decode()
                            with open(PASSWORD_FILE, "w") as file:
                                json.dump(data, file, indent=4)
                            print("Password updated successfully!")
                            break
                        else:
                            print("New password is not strong enough. A strong password must have at least 8 characters, one uppercase letter, one lowercase letter, one number, and one special character.")
                    return
                else:
                    print("Incorrect current password.")
                    return
        print(f"No matching username found for {service}.")
    else:
        print(f"No password found for {service}.")

# Main menu
def main():
    while True:
        print("\nPassword Manager")
        print("1. Save a password")
        print("2. Retrieve a password")
        print("3. Change a password")
        print("4. Exit")
        choice = input("Choose an option: ")

        if choice == "1":
            service = input("Enter the service name: ")
            username = input("Enter the username: ")
            while True:
                password = input("Enter the password: ")
                if is_strong_password(password):
                    save_password(service, username, password)
                    break
                else:
                    print("Password is not strong enough. A strong password must have at least 8 characters, one uppercase letter, one lowercase letter, one number, and one special character.")
        elif choice == "2":
            service = input("Enter the service name: ")
            retrieve_password(service)
        elif choice == "3":
            service = input("Enter the service name: ")
            username = input("Enter the username: ")
            change_password(service, username)
        elif choice == "4":
            print("Exiting Password Manager. Goodbye!")
            break
        else:
            print("Invalid choice. Please try again.")

if __name__ == "__main__":
    main()

