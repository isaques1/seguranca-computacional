import json
import base64
from cryptography.hazmat.primitives.asymmetric import dsa
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.fernet import Fernet

class Emissor:
    def __init__(self):
        self.chave_privada = dsa.generate_private_key(key_size=2048)
        self.chave_publica = self.chave_privada.public_key()
        self.chave_aes = Fernet.generate_key()
        self.cifra_aes = Fernet(self.chave_aes)

    def salvar_chave_publica(self, nome_arquivo="chave_publica.pem"):
        pem = self.chave_publica.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )
        with open(nome_arquivo, 'wb') as arquivo:
            arquivo.write(pem)

    def assinar_mensagem(self, mensagem_bytes):
        assinatura = self.chave_privada.sign(mensagem_bytes, hashes.SHA256())
        return base64.b64encode(assinatura).decode('utf-8')

    def preparar_pacote(self, mensagem, usar_criptografia=False):
        mensagem_bytes = mensagem.encode('utf-8')
        assinatura_b64 = self.assinar_mensagem(mensagem_bytes)
        
        if usar_criptografia:
            conteudo_final = self.cifra_aes.encrypt(mensagem_bytes).decode('utf-8')
            aviso_cripto = "SIM"
        else:
            conteudo_final = mensagem
            aviso_cripto = "NAO"

        return {
            "CRIPTOGRAFADO_AES": aviso_cripto,
            "ASSINATURA_DSA": assinatura_b64,
            "CONTEUDO": conteudo_final
        }

    def salvar_em_arquivo(self, pacote_dados, nome_arquivo="mensagem.json"):
        with open(nome_arquivo, 'w', encoding='utf-8') as arquivo:
            json.dump(pacote_dados, arquivo, indent=4)

if __name__ == "__main__":
    emissor = Emissor()
    emissor.salvar_chave_publica()
    
    print(emissor.chave_aes.decode('utf-8'))
    
    texto = input("Mensagem: ")
    opcao_cifra = input("Cifrar com AES? (S/N): ").strip().upper() == 'S'
    
    pacote = emissor.preparar_pacote(texto, usar_criptografia=opcao_cifra)
    emissor.salvar_em_arquivo(pacote)