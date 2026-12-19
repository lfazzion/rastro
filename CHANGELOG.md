# Mudanças

## 0.3.0

- Nova tela Registro: encontra entradas que apontam para programas e arquivos que não existem mais, agrupadas por programa, e consulta qualquer programa pelo nome. A limpeza salva um backup antes e pode ser desfeita em um clique. As entradas do usuário não pedem administrador; as do computador pedem permissão só na hora de limpar.
- Duplicados na tela Disco: arquivos iguais, com o conteúdo conferido, e a cópia recomendada para manter.
- Linha de comando no mesmo `Rastro.exe`: resumo, programas, sobras, caches, disco, duplicados, Registro, análise, desinstalação e remoção em duas etapas, com respostas curtas ou em JSON para scripts e automações. `Rastro.exe ajuda` lista tudo.
- As telas compartilham o que já leram: o mapa salvo do disco abre na hora e também mede programas e sobras, sem ler a unidade de novo.
- Análises longas rodam em segundo plano, sem travar a janela.
- O que foi removido pela linha de comando sai das listas da janela, e desfazer "ignorar" traz o item de volta sem nova varredura.
- Exclusão permanente opcional nas Configurações, para quem tem a Lixeira desativada. Vem desligada e pede uma confirmação a mais.
- Animações curtas, desligadas quando o Windows está configurado sem animações, e ícone do programa mais nítido em telas de alta resolução.

## 0.2.0

- Nova tela Disco: mapa do que ocupa espaço em cada unidade ou pasta, por pasta ou por tipo de arquivo, e lista dos maiores arquivos.
- A lista de programas agora inclui os da Microsoft Store, da Epic Games e os instalados só para o seu usuário, sem registro no Windows.
- Tamanho e unidade aparecem também para programas que não informam a pasta de instalação.
- Mais pastas do Windows e da Microsoft Store ficam protegidas contra remoção.
- Arquivos do OneDrive que estão só na nuvem não contam no tamanho.
- Análises salvas ocupam menos espaço. As antigas continuam abrindo.

## 0.1.0

Primeira versão pública.

- Varredura de sobras e busca por nome.
- Lista de programas com o tamanho de cada um.
- Análise automática de um programa antes e depois da desinstalação.
- Histórico com relatórios.
- Remoção somente pela Lixeira, com confirmação.
- Temas claro e escuro.
