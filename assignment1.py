from Crypto.Cipher import AES
from Crypto.PublicKey import RSA
from Crypto.Random import get_random_bytes
#Parses the file into 16 byte blocks, storing them in a list, adding padding if message is less than 16 bytes

def blockParse(file_path):
    byte_list = []
    with open(file_path, 'rb') as f:
        byte_list.append(f.read(54)) # Read the first 54 bytes (header) and append to list
        while True:
            data = f.read(16) # Read the first 16 bytes
            if not data:
                break
            else:
                if len(data) < 16:
                    amount = 16 - len(data)
                    data += bytes([amount]) * amount # Pad with the number of bytes added (PKCS#7)
                byte_list.append(data)
    return byte_list

def rebuildFile(blocks, output_path):
    with open(output_path, 'wb') as f:
        for block in blocks:
            f.write(block) 

def ecb_encrypt(file_path, key):
    blocks = blockParse(file_path) # Get the blocks from the file
    cipher = AES.new(key, AES.MODE_ECB) # To my understanding, makes a cipher object that encrypts based on the key
    encrypted_blocks = []
    encrypted_blocks.append(blocks[0]) # The first block is the header, so we don't want to encrypt it
    blocks = blocks[1:] # Remove the header from the list of blocks
    for block in blocks:
        encrypted_blocks.append(cipher.encrypt(block)) # Encrypt each block and append to list
    rebuildFile(encrypted_blocks, 'ecb_encrypted.bmp') # Rebuild the file with encrypted blocks

def main():
    key = get_random_bytes(16) 
    ecb_encrypt('mustang.bmp', key)
    #decrypts to check if encryption was successful
    cipher = AES.new(key, AES.MODE_ECB)
    with open('ecb_encrypted.bmp', 'rb') as f:
        encrypted_data = f.read()
        decrypted_data = cipher.decrypt(encrypted_data[54:]) # Skip the header
        with open('decrypted_mustang.bmp', 'wb') as df:
            df.write(encrypted_data[:54]) # Write the header
            df.write(decrypted_data) # Write the decrypted data
    

if __name__ == "__main__":
    main()