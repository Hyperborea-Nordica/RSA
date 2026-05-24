// RSA CLI Utility - Main program
// Based on code from Bruce Schneier's "Applied Cryptography"

#include "rsa.hpp"
#include <iostream>
#include <fstream>
#include <sstream>
#include <string>
#include <cstring>
#include <cstdlib>
#include <ctime>

// Helper function to convert vlong to hex string (simplified for demo)
std::string vlong_to_hex(const vlong& n) {
    // Simple conversion - for demonstration purposes
    // In production, this would be more sophisticated
    std::ostringstream oss;
    vlong temp = n;
    vlong zero = 0;
    if (temp == zero) {
        oss << "0";
    } else {
        // Convert to hex digit by digit (simplified)
        std::string hex_chars = "0123456789abcdef";
        std::string result;
        vlong sixteen = 16;
        while (temp > zero) {
            vlong rem = temp % sixteen;
            unsigned rem_val = rem;
            result = hex_chars[rem_val] + result;
            temp = temp / sixteen;
        }
        oss << result;
    }
    return oss.str();
}

// Helper function to convert hex string to vlong (simple version)
vlong hex_to_vlong(const std::string& hex) {
    vlong result = 0;
    vlong base = 16;
    for (size_t i = 0; i < hex.length(); ++i) {
        char c = hex[i];
        unsigned digit = 0;
        if (c >= '0' && c <= '9') {
            digit = c - '0';
        } else if (c >= 'a' && c <= 'f') {
            digit = c - 'a' + 10;
        } else if (c >= 'A' && c <= 'F') {
            digit = c - 'A' + 10;
        }
        vlong digit_vlong = digit;
        result = result * base + digit_vlong;
    }
    return result;
}

// Generate random string for key generation
std::string generate_random_string(size_t length) {
    std::string result;
    result.reserve(length);
    for (size_t i = 0; i < length; ++i) {
        result += static_cast<char>(rand() % 256);
    }
    return result;
}

// Save key to file
void save_key(const public_key& key, const std::string& filename) {
    std::ofstream file(filename.c_str());
    if (!file) {
        std::cerr << "Error: Cannot write to file " << filename << std::endl;
        return;
    }
    file << "RSA Public Key\n";
    file << "Modulus (m): " << vlong_to_hex(key.m) << "\n";
    file << "Exponent (e): " << vlong_to_hex(key.e) << "\n";
    file.close();
    std::cout << "Public key saved to " << filename << std::endl;
}

void save_private_key(const private_key& key, const std::string& filename) {
    std::ofstream file(filename.c_str());
    if (!file) {
        std::cerr << "Error: Cannot write to file " << filename << std::endl;
        return;
    }
    file << "RSA Private Key\n";
    file << "Modulus (m): " << vlong_to_hex(key.m) << "\n";
    file << "Exponent (e): " << vlong_to_hex(key.e) << "\n";
    file << "Prime p: " << vlong_to_hex(key.p) << "\n";
    file << "Prime q: " << vlong_to_hex(key.q) << "\n";
    file.close();
    std::cout << "Private key saved to " << filename << std::endl;
}

// Load key from file (simplified - for demo purposes)
public_key load_public_key(const std::string& filename) {
    public_key key;
    std::ifstream file(filename.c_str());
    if (!file) {
        std::cerr << "Error: Cannot read file " << filename << std::endl;
        return key;
    }
    std::string line;
    while (std::getline(file, line)) {
        if (line.find("Modulus (m):") != std::string::npos) {
            size_t pos = line.find(": ");
            if (pos != std::string::npos) {
                key.m = hex_to_vlong(line.substr(pos + 2));
            }
        } else if (line.find("Exponent (e):") != std::string::npos) {
            size_t pos = line.find(": ");
            if (pos != std::string::npos) {
                key.e = hex_to_vlong(line.substr(pos + 2));
            }
        }
    }
    file.close();
    return key;
}

private_key load_private_key(const std::string& filename) {
    private_key key;
    std::ifstream file(filename.c_str());
    if (!file) {
        std::cerr << "Error: Cannot read file " << filename << std::endl;
        return key;
    }
    std::string line;
    while (std::getline(file, line)) {
        if (line.find("Modulus (m):") != std::string::npos) {
            size_t pos = line.find(": ");
            if (pos != std::string::npos) {
                key.m = hex_to_vlong(line.substr(pos + 2));
            }
        } else if (line.find("Exponent (e):") != std::string::npos) {
            size_t pos = line.find(": ");
            if (pos != std::string::npos) {
                key.e = hex_to_vlong(line.substr(pos + 2));
            }
        } else if (line.find("Prime p:") != std::string::npos) {
            size_t pos = line.find(": ");
            if (pos != std::string::npos) {
                key.p = hex_to_vlong(line.substr(pos + 2));
            }
        } else if (line.find("Prime q:") != std::string::npos) {
            size_t pos = line.find(": ");
            if (pos != std::string::npos) {
                key.q = hex_to_vlong(line.substr(pos + 2));
            }
        }
    }
    file.close();
    return key;
}

void print_usage(const char* progname) {
    std::cout << "RSA Encryption/Decryption Utility\n";
    std::cout << "Based on Bruce Schneier's Applied Cryptography\n\n";
    std::cout << "Usage:\n";
    std::cout << "  " << progname << " genkey <public_key_file> <private_key_file> [seed1] [seed2]\n";
    std::cout << "    Generate a new RSA key pair\n";
    std::cout << "    If seeds are not provided, random values will be used\n\n";
    std::cout << "  " << progname << " encrypt <public_key_file> <input_file> <output_file>\n";
    std::cout << "    Encrypt a file using public key\n\n";
    std::cout << "  " << progname << " decrypt <private_key_file> <input_file> <output_file>\n";
    std::cout << "    Decrypt a file using private key\n\n";
    std::cout << "  " << progname << " test\n";
    std::cout << "    Run encryption/decryption test\n\n";
}

vlong string_to_vlong(const std::string& str) {
    vlong result = 0;
    vlong base = 256;
    vlong zero = 0;
    size_t max_len = (str.length() < 32) ? str.length() : 32; // Limit to 32 bytes
    for (size_t i = 0; i < max_len; ++i) {
        vlong char_val = (unsigned char)str[i];
        result = result * base + char_val;
    }
    return result;
}

std::string vlong_to_string(const vlong& n) {
    std::string result;
    vlong temp = n;
    vlong base = 256;
    vlong zero = 0;
    while (temp > zero) {
        vlong rem = temp % base;
        unsigned char_val = rem;
        result = static_cast<char>(char_val) + result;
        temp = temp / base;
    }
    return result;
}

int main(int argc, char* argv[]) {
    srand(static_cast<unsigned int>(time(0)));
    
    if (argc < 2) {
        print_usage(argv[0]);
        return 1;
    }
    
    std::string command = argv[1];
    
    if (command == "genkey") {
        if (argc < 4) {
            std::cerr << "Error: genkey requires at least 3 arguments\n";
            print_usage(argv[0]);
            return 1;
        }
        
        std::string pub_file = argv[2];
        std::string priv_file = argv[3];
        
        std::string seed1, seed2;
        if (argc >= 5) {
            seed1 = argv[4];
        } else {
            seed1 = generate_random_string(35);
        }
        
        if (argc >= 6) {
            seed2 = argv[5];
        } else {
            seed2 = generate_random_string(35);
        }
        
        std::cout << "Generating RSA key pair...\n";
        std::cout << "This may take a while...\n";
        
        private_key priv;
        priv.create(seed1.c_str(), seed2.c_str());
        
        public_key pub;
        pub.m = priv.m;
        pub.e = priv.e;
        
        save_private_key(priv, priv_file);
        save_key(pub, pub_file);
        
        std::cout << "Key generation complete!\n";
        
    } else if (command == "encrypt") {
        if (argc < 5) {
            std::cerr << "Error: encrypt requires 4 arguments\n";
            print_usage(argv[0]);
            return 1;
        }
        
        std::string key_file = argv[2];
        std::string input_file = argv[3];
        std::string output_file = argv[4];
        
        public_key key = load_public_key(key_file);
        
        std::ifstream in(input_file.c_str(), std::ios::binary);
        if (!in) {
            std::cerr << "Error: Cannot read input file " << input_file << std::endl;
            return 1;
        }
        
        std::ofstream out(output_file.c_str(), std::ios::binary);
        if (!out) {
            std::cerr << "Error: Cannot write to output file " << output_file << std::endl;
            return 1;
        }
        
        std::cout << "Encrypting...\n";
        
        // Read and encrypt in blocks
        char buffer[32]; // Small blocks to fit in modulus
        while (in.read(buffer, sizeof(buffer)) || in.gcount() > 0) {
            std::string block(buffer, in.gcount());
            vlong plain = string_to_vlong(block);
            vlong zero = 0;
            
            if (plain >= key.m) {
                std::cerr << "Warning: Message too large for key. Truncating.\n";
                plain = plain % key.m;
            }
            
            vlong cipher = key.encrypt(plain);
            
            // Write as hex
            out << vlong_to_hex(cipher) << "\n";
        }
        
        in.close();
        out.close();
        
        std::cout << "Encryption complete! Output written to " << output_file << std::endl;
        
    } else if (command == "decrypt") {
        if (argc < 5) {
            std::cerr << "Error: decrypt requires 4 arguments\n";
            print_usage(argv[0]);
            return 1;
        }
        
        std::string key_file = argv[2];
        std::string input_file = argv[3];
        std::string output_file = argv[4];
        
        private_key key = load_private_key(key_file);
        
        std::ifstream in(input_file.c_str());
        if (!in) {
            std::cerr << "Error: Cannot read input file " << input_file << std::endl;
            return 1;
        }
        
        std::ofstream out(output_file.c_str(), std::ios::binary);
        if (!out) {
            std::cerr << "Error: Cannot write to output file " << output_file << std::endl;
            return 1;
        }
        
        std::cout << "Decrypting...\n";
        
        std::string line;
        while (std::getline(in, line)) {
            if (line.empty()) continue;
            vlong cipher = hex_to_vlong(line);
            vlong plain = key.decrypt(cipher);
            std::string plaintext = vlong_to_string(plain);
            out.write(plaintext.c_str(), plaintext.length());
        }
        
        in.close();
        out.close();
        
        std::cout << "Decryption complete! Output written to " << output_file << std::endl;
        
    } else if (command == "test") {
        std::cout << "Running RSA encryption/decryption test...\n\n";
        
        // Generate test keys
        std::cout << "Step 1: Generating test key pair...\n";
        private_key priv;
        priv.create(
            "This is a test seed for prime number generation...",
            "And this is another test seed for the second prime..."
        );
        
        public_key pub;
        pub.m = priv.m;
        pub.e = priv.e;
        
        std::cout << "Key generation complete.\n\n";
        
        // Test message
        std::string test_message = "Hello, RSA!";
        std::cout << "Step 2: Test message: \"" << test_message << "\"\n\n";
        
        // Encrypt
        std::cout << "Step 3: Encrypting...\n";
        vlong plain = string_to_vlong(test_message);
        vlong zero = 0;
        if (plain >= pub.m) {
            std::cerr << "Warning: Message too large, using smaller message\n";
            plain = plain % pub.m;
        }
        
        vlong cipher = pub.encrypt(plain);
        std::cout << "Ciphertext (hex): " << vlong_to_hex(cipher) << "\n\n";
        
        // Decrypt
        std::cout << "Step 4: Decrypting...\n";
        vlong decrypted = priv.decrypt(cipher);
        std::string decrypted_message = vlong_to_string(decrypted);
        std::cout << "Decrypted message: \"" << decrypted_message << "\"\n\n";
        
        // Verify
        if (decrypted_message == test_message) {
            std::cout << "SUCCESS: Encryption and decryption test passed!\n";
            return 0;
        } else {
            std::cout << "FAILED: Decrypted message does not match original!\n";
            return 1;
        }
        
    } else {
        std::cerr << "Error: Unknown command \"" << command << "\"\n\n";
        print_usage(argv[0]);
        return 1;
    }
    
    return 0;
}
