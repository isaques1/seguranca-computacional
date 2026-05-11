import json
import base64
from cryptography.hazmat.primitives.asymmetric import dsa
from cryptography.hazmat.primitives.asymmetric.dsa import DSAPublicKey
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.exceptions import InvalidSignature
from cryptography.fernet import Fernet

class Receptor:
    def __init__(self, arquivo_chave_publica="chave_publica.pem", chave_aes=None):
        try:
            with open(arquivo_chave_publica, 'rb') as arquivo_pem:
                dados_pem = arquivo_pem.read()
                self.chave_publica = serialization.load_pem_public_key(dados_pem)
        except (FileNotFoundError, ValueError):
            exit()

        self.cifra_aes = Fernet(chave_aes.encode('utf-8')) if chave_aes else None

    def ler_arquivo(self, nome_arquivo="mensagem.json"):
        try:
            with open(nome_arquivo, 'r', encoding='utf-8') as arquivo:
                return json.load(arquivo)
        except FileNotFoundError:
            return None

    def verificar_assinatura(self, mensagem_bytes, assinatura_bytes):
        try:
            if isinstance(self.chave_publica, DSAPublicKey):
                self.chave_publica.verify(assinatura_bytes, mensagem_bytes, hashes.SHA256())
                return True
            return False
        except InvalidSignature:
            return False

    def processar_pacote(self, dados_recebidos):
        status_cripto = dados_recebidos["CRIPTOGRAFADO_AES"]
        assinatura_bytes = base64.b64decode(dados_recebidos["ASSINATURA_DSA"])
        conteudo_recebido = dados_recebidos["CONTEUDO"]
        
        if status_cripto == 'SIM':
            if not self.cifra_aes:
                return "Erro: Chave AES ausente."
            try:
                mensagem_bytes = self.cifra_aes.decrypt(conteudo_recebido.encode('utf-8'))
            except Exception:
                return "Erro na decriptografia."
        else:
            mensagem_bytes = conteudo_recebido.encode('utf-8')
            
        autentico = self.verificar_assinatura(mensagem_bytes, assinatura_bytes)
        mensagem_clara = mensagem_bytes.decode('utf-8')
        
        if autentico:
            return f"Assinatura Valida. Mensagem: '{mensagem_clara}'"
        else:
            return "Assinatura Invalida."

if __name__ == "__main__":
    chave_simetrica = input("Chave AES (ou deixe em branco): ").strip()
    if not chave_simetrica:
        chave_simetrica = None

    receptor = Receptor(chave_aes=chave_simetrica)
    dados_arquivo = receptor.ler_arquivo("mensagem.json")
    
    if dados_arquivo:
        print(receptor.processar_pacote(dados_arquivo))
    else:
        print("Arquivo mensagem.json nao encontrado.")