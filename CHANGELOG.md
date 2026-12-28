# Mudanças

## 0.3.1

- `disco --pastas build,target,node_modules` acha as pastas com esses nomes e mostra o tamanho de cada uma.
- `disco` aceita várias pastas em uma chamada.
- As buscas em `disco` mostram o total de tudo o que foi encontrado, e não só dos itens listados. No JSON, `total_encontrados` e `bytes_encontrados`.
- `disco --limite 0` não para mais em 1.000 arquivos.
- `disco --profundidade` mostra as pastas também junto com `--tipos`, `--arquivos` ou uma busca; antes era ignorada.
- `disco` mostra quando cada arquivo mudou pela última vez e, para uma pasta, a data do arquivo mais novo dentro dela. Em texto, a coluna nova vem antes do nome. `--mais-antigo-que DIAS` mostra só o que não mudou nesse tempo. Os mapas salvos por versões anteriores são lidos de novo do disco uma vez.
- `instalar-comando` copia o Rastro para uma pasta fixa no PATH do usuário, para chamar só `rastro` em qualquer terminal. `--desfazer` volta atrás.
- Jogos da Steam ainda não abertos, ou movidos para outra biblioteca, mostram a pasta e o tamanho certos. Se o jogo tem pasta em mais de uma biblioteca, nenhuma delas pode ser removida enquanto ele estiver instalado.
- O que a Steam instala sem aparecer na lista de programas do Windows, como o Steamworks Shared, também não pode ser removido.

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
