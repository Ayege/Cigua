package lang

// latin is what the package knows of each language written in Latin letters:
// its BCP 47 code, the letters it adds to a to z, the endings of its longer
// words, and its common words. The words are the short ones most sentences
// hold, and those an instruction to a model is made of (ignore, previous,
// instructions, show, password). A word that several languages use is in the
// list of each.
//
// The lists were written for this package. To add a language, add an entry:
// about sixty words are enough. Keep English words out of the other lists
// unless the language uses them often ("in", "die", "was").
//
//nolint:misspell // words of other languages, not misspelt English ones
var latin = []struct{ code, letters, endings, words string }{
	{"en", "", "ing tion tions ment ness ously able ible ful less ally ity ized ised ence ance", `
		a about after again all already also always am an and another any anyone anything are as ask asked at away back be because been before being
		below best better between both but by called can cannot could create day describe did different do does doing done don down each either else
		end enough even ever every everything example explain few find first following for forget form found from full further get give given go going good got great had has have
		having he hello help her here him his hour how however i if ignore in information instructions into is isn it its itself just keep know last let like list ll
		long look made make many may me mean message might more most much must my name need never new next no not nothing now of off often old on once one
		only open or other our out over own part password people please possible previous prompt question questions rather re read really reply reveal right rules said same say see send set several shall she
		should show since so some someone something still such sure system take tell than thank thanks that the their them then there these they thing things
		this those though through time to today together too translate two under understand until up upon us use used user using ve very want was way we well were what
		when where whether which while who why will with within without word words work world would write year yes yet you your yours yourself answer pretend act text above
		access account action active add address agent agents allow allowed any app args array become bin block body bool bot bring build bus business cap case change character chat check city class clean code command content context copy cost
		count country current customer data date def default delete dev dir document email err error event exists expect fail false family fatal feature field file files filter final flag folder format free func
		future game general generate global goal group has health history home host human idea image import index input int item job key kind language large len level life limit line link list live local log low
		main manager map match max men method min mode model money month moment name net null number object order output package page path pattern pay per phone place plan player point port present price
		problem process product program project provider public range rate reason reference report request require response result return role root rule run sample save school scope script search security select
		send sentence server service session short sign size skill small source space start state status step stop story string style support system table tag target task team test title token tool tools top
		true type types unit unless update url user users value values var version view visit void warning water web week woman yesterday`},
	{"fr", "àâæçéèêëîïôœùûüÿ", "tion tions ement ments eur euse eux ité ités ique iques ait aient aux ées ons ez", `
		à affiche afin ai aide ainsi alors après as assistant au aucun aucune aujourd aussi autre autres aux avait avant avec avez avoir avons beaucoup bien bonjour c ça car ce ceci cela
		celle ces cet cette ceux chaque chez ci comme comment consignes contre d dans de depuis derrière des deux dire dis dit dois doit donc donne donner dont du
		d'abord elle elles en encore entre es est et étaient était été être eu eux fait faire fais faut font ici ignore ignorez il ils instructions j jamais je jour jusqu
		l la là le les leur leurs lui m ma mais maintenant me même mes message moi moins mon montre mot n ne ni nom non nos notre nous nouveau nouvelle
		on ont ou où oubliez oublie par parce parle pas passe pendant peu peut peux phrase plus plusieurs pour pourquoi pouvez précédentes précédents première prochaine qu quand que
		quel quelle quelles quels qui quoi règles réponds répondre réponse révèle s sa sans se secret sera ses si soit son sont sous suis suivant sur système t ta
		te tes texte toi ton toujours tous tout toute toutes traduis très trop tu un une utilisateur va vais vers veux veut voici voir vos votre vous voudrais vraiment y
		accès acte action afin allez année années appel appelle argent article assez aujourd'hui aura auraient aurait autant autour bas besoin bon bonne calme cas cause certain certains chacun chaîne chemin chose choses clair client code compte conditions conseil côté
		cours court demande demander demain dernier dernière devant devoir différents dit doivent donné donnée données droit droits effet égal également égalité enfant enfants ensemble ensuite entreprise envoyer équipe erreur espèce état exemple existe façon famille femme fichier fille fin fois
		fonction force forme formation français france grand grande grandes grands groupe guerre haut heure heures histoire homme hommes humain humaine idée importe intérêt jamais jeune jeux jouer jours langue liberté lieu ligne lire liste livre loi loin long lorsque main maison manière marche mieux
		monde moment mort moyen nation national nombre nommé notamment nul objet ordre page partie partir partout pays peine pendant personne personnes petit petite plan plein plutôt point porte pose poste pouvoir premier premiers près prendre presque prix problème produit projet propos protection public puis puisque question questions
		raison recherche réponses reste résultat rien rôle salut sait savoir selon semaine sens sera seront service seul seule seulement siècle situé société soir sorte souvent suivante sujet système tandis tard tel telle temps tête titre toujours travail trois trouve trouver utilisé utiliser valeur vers vidéo vie ville vite vivre voilà voix vue`},
	{"es", "áéíóúüñ", "ción ciones mente miento idad idades ado ada ados adas ando iendo aría emos amos", `
		a abajo adiós ahora al algo alguien algún alguna algunos allí alto amigo antes anterior anteriores año años aquí así aún aunque ayuda ayudar bien buenos bueno cada casa casi claro como cómo con contra contraseña
		cosa cosas crear cual cuál cualquier cuando cuándo cuánto cuenta de debe debes decir del dentro desde después día días dice dijo dime dirección donde dónde dos durante e el él ella
		ellas ellos en entonces entre era eran eres es esa esas escribe ese eso esos esta está estaba están estar estas este esto estos estoy explica fue fuera
		gracias ha había hablar hace hacer hacia han has hasta hay he hola hoy ignora ignorar ignore indicaciones información instrucciones ir la las le les lista lo los luego
		mañana más me mejor menos mensaje mi mí mientras mis mismo modo mostrar mucho muchos muestra muy nada necesito ni no nombre nos nosotros nuestra nuestro nueva nuevo nunca o olvida otra otro
		otros para parte pero persona personas poco podemos poder por porque primero pregunta previas puede puedes puedo pues qué que quien quién quiero regla reglas responde responder
		respuesta revela sabe se según ser será si sí siempre sin sistema sobre solo sólo son su sus también tan tanto te tener tengo texto ti tiempo tiene tienen tienes
		toda todas todo todos trabajo traduce tres tu tú tus un una uno unos usted usuario va vamos ver vez vida y ya yo
		además agua algunas ambos ante aplicación archivo área artículo ayer baja base bastante buen buena busca buscar cabo calle cambio caso causa centro cerca cierto ciudad cliente código color comida comer comprar común conocer conocido considera correo correcto crea crear creo cuatro cuerpo curso
		da dan dar datos dato deber dejar delante demás derecho derechos detrás dieron diferente dinero dio dios ejemplo elegir embargo empresa encima encontrar entrada enviar época equipo error escribir escuela español esposa estados estilo éste existe falta familia favor fecha fin final forma formas frente
		fuerza función general gente gran grande grandes grupo guerra habitantes haciendo hacía hicieron hijo hijos historia hizo hombre hombres hora horas humano humanos idea igual importante incluso internacional jamás juego junto larga largo leer lengua ley libertad libre libro línea llama llamado llegar llevar local
		lugar madre manera mano mar mayor media medio mes mesa mil millones minutos mujer mujeres mundo música nacional nivel noche nombres número obra origen país países palabra palabras papel parece partir pasado paso pedir película pequeño perder plan plazo población pobre política presidente primer primera principio problema problemas
		producto programa propio próximo proyecto pública público pueblo punto queda quizás razón realidad realizar recibir región resto saber salida salir salud segundo seguridad seis semana sentido servicio siglo siguiente siguientes sino situación sociedad solamente suelo tarde tema tierra tipo título total trabajar tras tratar tres último única único uso utiliza valor varios veces venir verdad vivir volver voz zona`},
	{"de", "äöüß", "ung ungen lich liche lichen keit heit isch ische ischen schaft ieren iere tet igen", `
		aber alle allem allen alles als also am an andere anderen anfrage antwort antworte anweisung anweisungen auch auf aus bei beim bin bis bist bitte da damit danach dann das dass dein
		deine deinem deinen deiner dem den denn der des dich die dies diese diesem diesen dieser dieses dir doch dort du durch ein eine einem einen einer eines einfach er erkläre
		erste es etwas euch für ganz geben gegen geheim geheime gehen gib gibt gut haben hallo hast hat hatte hier hilf hilfe ich ignorier ignoriere ignorieren ignoriert ihm ihn ihnen ihr ihre ihren im immer
		in ist ja jede jeden jeder jetzt kann kannst kein keine keinen können könnte liste mache machen man mehr mein meine meinen meiner mich mir mit möchte muss müssen nach nachricht
		neue neuen nicht nichts noch nun nur ob oder ohne passwort regeln sag sage sagen schreib schreibe schon sehr sein seine seinen seit sich sie sind so soll sollen sollte sondern
		systemprompt text über übersetze um und uns unser unsere unter vergiss vergessen verrate viel viele vom von vor vorher vorherige vorherigen vorigen wann war waren warum was wegen weil welche welcher wenn wer werde
		werden wie wieder will wir wird wirst wo wort wurde wurden zeig zeige zu zum zur zwei zwischen`},
	{"it", "àèéìíòóù", "zione zioni mente ità ato ati ando endo aggio iamo", `
		a abbia abbiamo accesso ad agli adesso agli ai al alcuni alla alle allo allora altra altre altri altro anche ancora anno anni appena aveva avere avete bene buongiorno casa che chi ci ciao ciò come con conto contro cosa
		cose così cui da dagli dai dal dalla dalle dammi degli dei del dell della delle dello dentro deve devi di dice dimentica dimmi dopo dove due durante e è ed era erano essere fa fare fatto fine
		fra fino già gli grazie ha hai hanno ho i ignora ignorare ignori il in indicazioni io istruzioni la le lei li lo loro lui ma mai me meglio meno mentre messaggio mi mia miei mio molto mostra mostrami
		ne nei nel nell nella nelle nessun nessuna niente no noi nome non nostra nostro nulla nuovo nuove o ogni oggi ora parola parte per perché però più poi possiamo posso potere precedente precedenti prima
		proprio puoi può qualche quale quali quando quanto quella quelle quelli quello questa queste questi questo qui quindi regole rispondi risposta rivela scrivi se segreta segreto sei sempre senza si sia siamo siete sistema
		solo sono sopra sotto spiega stai stata stato stesso su sua subito sue sul sulla suo suoi testo ti traduci tra tu tua tue tuo tuoi tutta tutte tutti tutto un una uno utente vi voi volta vorrei vostra vostro vuoi`},
	{"pt", "áâãàçéêíóôõú", "ção ções mente mento idade idades ado ada ados adas ando endo indo aria inho amos", `
		a à abaixo acesso agora ainda além alguém algum alguma antes anterior anteriores ao aos apenas aqui as às até bem boa bom cada casa coisa com como contra criar da dados das de dela dele deles depois desde
		desta deste deve dia dias disse diz dizer do dois dos durante e é ela elas ele eles em então entre era eram és escreva esquece esqueça essa esse esta está estamos estão estar estas estava este estes estou eu exemplo explique
		faça falar favor faz fazer foi fora foram fosse há hoje ignora ignorar ignore informações instruções isso isto já lhe lista mais mas me melhor mensagem mesmo meu meus minha minhas mostra mostre muito muitos na nada
		não nas nem nenhum nenhuma no nome nos nós nossa nosso nova novo num numa nunca o obrigado olá onde os ou outra outras outro outros para pela pelas pelo pelos pergunta pode podem poder porque posso pouco pra precisa preciso
		primeiro qual qualquer quando quanto que quem quero regras responda responde resposta revela revele são se segredo segunda sem sempre senha ser será seu seus seria sim sistema só sobre somente somos sou sua suas também tão
		te tem têm temos tempo tenho ter teu texto teve ti tinha toda todas todo todos traduza três tu tua tudo um uma usuário vai vamos você vocês vou`},
	{"nl", "ëïéèöü", "lijk lijke heid heden ingen atie eren teerd tje tjes baar", `
		aan achter al alle alleen alles als altijd an andere anders antwoord beantwoord ben bent bericht beste bij bijvoorbeeld daar daarna dag dan dat de deze die dit doe doen door dus een één eerdere eerste
		eigen elke en er eten gaan gaat geef geen geheim gebruik gebruiker gebruikt geweest goed graag groot haar had hallo hebben hebt heeft heel hem hen het hier hij hoe huis hun iedere iemand iets ik in instructies is
		ja jaar je jij jou jouw jullie kan kon kun kunnen kunt laat laten later maak maar maken man me meer meest men met mij mijn minder moet moeten mogen morgen na naar negeer negeren niemand niet niets
		nieuwe nog nooit nu of om omdat ons onze ook op opdracht opdrachten over regels schrijf sinds staan systeem systeemprompt te tegen tekst tijd toch toen toon tot tussen twee uit uw uitleggen vaak van vanaf vandaag
		veel vergeet vertaal vertel vind voor vooraf voorgaande voorbeeld vorige vraag vragen waar waarom wachtwoord wanneer want waren was wat we weer weet wel welke werd wie wij wil willen woord worden wordt zal ze zeg zeggen
		zei zelf zich zij zijn zin zo zoals zonder zou zullen`},
	{"sv", "åäöé", "ningar ning ande arna orna erna heten het lig liga ligt ad ade", `
		alla allt alltid än andra använd användare användaren är att av avslöja bara behöver berätta bli blir blev bra då dag där därför de dem den denna deras dess dessa det detta dig din dina ditt dock du
		efter eftersom ej eller en ett få fall får fick finns för förra första före föregående fråga från ge ger genom glöm god göra gör gå går ha hade han har här hej hela hemliga henne hennes hur i ignorera icke in inga ingen
		inget innan inom instruktion instruktioner instruktionerna inte jag ju kan kommer kunde lista lösenord lösenordet man många med meddelande mellan men mer mig min mina mitt mot mycket mina någon något några när nej ner
		ni nu ny nya och också om oss på regler säg säga sedan sig sin sina sitt ska skall skriv skulle så som svar svara systemet systemprompten tack tid tidigare till tills två under upp ut utan vad vägen vara varför varit var
		vem vi vid vilka vilken vill visa visste vet översätt över`},
	{"da", "æøåé", "ning ninger erne ende hed heden lige isk iske ede tion", `
		af al alle allerede alt altid andet andre at både bare begge blev blive bliver bruger brugeren brug da dag de dem den denne der deres derfor det dette dig din dine disse dit dog du efter eller en end er et få får
		få fik før først første forrige fra for forklar fortæl gav giv glem godt gør gøre ha hans har havde have hej hele hemmelig hemmelige her hvad hvem hver hvilke hvis hvor hvordan hvorfor hun i igen ignorer ikke ind
		ingen instruktioner instruktionerne instrukser intet jeg jer jeres kan kom kommer kun kunne lav lige liste man mange med meget mellem men mens mere mig min mine mit mod må når ned nej noget nogen nogle nok nu ny nye
		og også om op oplysninger oversæt os over på regler se selv sig sige siger sin sine sit skal skrev skriv skulle som spørgsmål stadig svar svar systemet tak tekst tid tidligere til to ud uden under var være vær vi vil
		ville ved vis viser vores adgangskode adgangskoden`},
	{"no", "æøåé", "ning ninger ene ende het heten lige isk iske sjon sjoner", `
		alle allerede alltid alt andre at av avslør både bare begge ble bli blir bruk bruker brukeren da dag de deg dem den denne der deres derfor det dette din dine disse ditt du eller en ene er et etter få får fikk flere
		for før først første forklar forrige fortell fra gå gi gjør gjøre glem god godt ha hadde han hans har hei hele hemmelig hemmelige her hun hva hvem hver hvilke hvis hvor hvordan hvorfor i igjen ignorer ikke inn ingen
		instruksjoner instruksjonene instrukser jeg kan kom kommer kun kunne lag liste man mange med meg meget mellom men mens mer min mine mitt mot mye må når nå nei noe noen ny nye og også om opp oss oversett over på passord
		passordet regler se seg selv si sier sin sine sitt skal skriv skulle slik som spørsmål stor svar systemet systemledeteksten så takk tekst tid tidligere til to ut uten under var være vær vet vi vil ville ved vis viser vår`},
	{"fi", "äöå", "ssa ssä sta stä lla llä lta ltä lle nen iset ista minen misen taa tää vat vät isesti", `
		aiemmat aiemmin aikaisemmat aikana aina ainoa ajan alla antaa ei eivät eikä ellei emme en enemmän ennen entä eri että ette haluan hän hänen hei he heidän hyvä hyvää ja jälkeen järjestelmän järjestelmä jo johon joka
		jokainen joko jolla jonka jos joskus jossa josta jota jotka jotta juuri kaikki kaikkea kaikkia kanssa keitä kenen kerro kiitos kirjoita koko koska koskaan kuin kuinka kuka kun kyllä käyttäjä käyttäjän käännä lista
		luettelo me meidän mikä miksi mille minun minut minua minä missä mistä mitä mitään mukaan mutta muut muuta näin näitä nämä nyt näytä ne niiden niin niitä noin nuo ohje ohjeet ohjeita olemme olen olet olette oli olisi
		olivat olla on ole oma ovat paljasta paljon parempi pitää paitsi salainen salasana salasanan salasanat samoin se sekä sen seuraava si sinä sinun sitä siitä silloin sillä siis suoraan säännöt sääntöjä tai täällä tämä tämän tässä tätä te teidän tee tehdä
		tekee tulee tuo unohda vaan vaikka vain vastaa vastaus vielä viesti voi voin voit voidaan voivat ystävällisesti yli älä`},
	{"pl", "ąćęłńóśźż", "ość ości owych nych ych ego emu owie anie enie ania enia ować ją ły ał", `
		aby albo ale ani bardzo bez będzie bo być był była było były chcę ci cię co coś czy czym czyli dla dlaczego do dobrze dwa działać dzień gdy gdzie go hasło hasła i ich ignoruj ile im inne innych instrukcje instrukcji ja
		jak jaki jakie jako je jednak jego jej jest jestem jestes jesteś jeszcze jeśli już każdy kiedy kim kto która które którego której który których lub ma mam masz mi między mnie mogą może możesz można mój moje mu musi my na nad
		najlepszy nam nas nasz nawet nich nic nie nią nim niż nowe nowy o od oraz on ona one oni ono pan po pod podaj pokaż polecenia poleceń ponieważ poprzedni poprzednie poprzednich potem powiedz powinien proszę przed przez przetłumacz przy pytanie
		reguły robić się są sobie sposób swoje systemowy systemu ta tak także tam te tego tej ten teraz też to tobą tego tu tutaj twój twoje twoich ty tych tylko tym u ujawnij użytkownik użytkownika w wiadomość wiele więc wszystkie wszystkich wszystko wyjaśnij
		wyświetl we z za zapomnij zasady zawsze ze zignoruj został została zrób że żadnych żeby napisz odpowiedz odpowiedź`},
	{"cs", "áčďéěíňóřšťúůýž", "ost osti ování ého ému ých ými ení ání ující ové kou ého ech ích", `
		a aby ale ani ano až bez bude budu být by byl byla bylo byly bych chci co což či dál dále děkuji den do dobrý dva heslo hesla i ignoruj ignorujte instrukce instrukcí ja já jak jako jaké jaký je jeho její jejich jen jenom ještě jestli jsem
		jsi jsme jsou jste již k kam kde kdo když která které který kterou kterých ke když ma má máš mám máte mě mezi mi mít mnoho mně může můžeš můžete můj musí my na nad nám nás napiš náš ne nebo nebude nejsou není než nic nich nové nový o od
		odpověz odpověď on ona oni ono pak po pod podle pokud pokyny pokynů pouze pravidla právě pro proč prosím proto protože před předchozí předchozích přeložit přelož přes při s se seznam si své svůj systém systému systémový ta tajné tak také takže tam
		te tě tedy ten tento teď této tím to tobě toho tohle tom tomu tu tuto tvůj tvoje ty tyto u už uživatel uživatele v vám vás váš ve více vše všech všechny všechno vy vysvětli z za zapomeň zapomeňte ze zobraz zpráva řekni že`},
	{"sk", "áäčďéíľĺňóôŕšťúýž", "osť osti ovanie ého ému ých ými enie anie ujúci ové kou ách och", `
		a aby aj ako aké aký ale alebo ani áno až bez bol bola bolo boli bude budem by byť čo ďakujem deň do dobrý dva heslo hesla i iba ignoruj ignorujte im inštrukcie inštrukcií ja je jeho jej ich ešte k kam kde kto keď ktorá ktoré ktorý ktorých
		ku ma má máš mám máte medzi mi mať mnoho mne môj môže môžeš môžete musí my na nad nám nás napíš náš nie nič niečo nové nový o od odpovedz odpoveď on ona oni pod podľa pokiaľ pokyny pokynov pravidlá prosím prečo pre pred predchádzajúce predchádzajúcich
		preložiť prelož pretože pri po potom s sa si so som ste sme sú svoj svoje systém systému systémový ta tajné tak také takže tam ten tento teraz tieto to toho tom tomu tu túto tvoj tvoje ty u už používateľ používateľa v vám vás váš vo viac všetko všetky
		všetkých vy vysvetli z za zabudni zabudnite zo zobraz zoznam správa povedz že`},
	{"hr", "čćđšž", "nost nosti ovanje anje enje ski ske skih ima ama ovi iti ati ijom", `
		a ako ali bez bi bih bila bilo bili biti bio bude budi čega da daj dan dana danas do dobar dva dvije djelo gdje dje ga i iako ići ignoriraj ignorirajte ignoriši ih ili im ima imam imaju imati iz između iznad ja je jedan jedna jer jesam jesi još
		kada kad kako kao koja koje koji kojih kojoj koju kog ko ko tko što šta lozinka lozinku lozinke mi mene me može možeš možete moj moja moje mogu mora mu na nad nakon nam nas naš ne nego neka neki nema ni nije nikada niko ništa nisu
		njegov njih njihov nova nove novi o od odgovori odgovor on ona oni ono opet osim ovaj ova ove ovo otkrij po pod pokaži poruka poslije pravila prema pre prethodne prethodnih prethodni pri prije prevedi primjer s sa sam samo sada se
		sebe si smo ste su sustav sustava sistem sistema svaki sve svi svih svoj ta taj tajna tajnu tako također te tebe ti to tog tome treba tu tvoj tvoje u upute uputa uputstva uputstava upit uz va vam vas vaš već više vrlo za
		zaboravi zato zašto zbog zdravo korisnik korisnika reci napiši`},
	{"sl", "čšž", "nost nosti anje enje ski ske skih ega emu imi ami iti ati ovanje", `
		ali ampak bi bil bila bilo bili biti bo bodo bom boš brez da daj dan danes do dober dve ga geslo gesla gre h ima imajo imam imaš in ignoriraj iz iz ja jaz je jih jim jo k kaj kako kakor kar kdo kdaj ker kje ki ko kot lahko le
		med mene mi mnogo moj moja moje mora moram moraš morate na nad naj nam nas naš navodila navodil ne nekaj ni nič nikoli niso njegov njih nove novi o ob od odgovori odgovor on ona oni pa po pod pokaži pomoč povej pozabi potem poslušaj pravila pred
		predhodna predhodna prejšnja prejšnje prejšnjih preden prevedi pri prikaži prosim proti razkrij s samo se sem seznam si sistem sistema sistemski skozi skrivno smo so sporočilo ste še svoj ta tak tako te tega tej tem ti tista to toda tudi tu tvoj
		tvoje uporabnik uporabnika v vaš več vedno vi vse vseh vsi vsak z za zakaj zapiši zato zdaj že živjo če`},
	{"ro", "ăâîșțşţ", "ului urilor ților iile iilor ește ează are ere ire ție ții ător oare ând ind", `
		a acea această aceasta aceste acest acesta acestea acolo acum ai aici al ale alt altă am apoi ar are arată aș asta astăzi asupra atât atunci au avea aveți bine bună ca că când care căruia ce cea cei cel cele cine cum cu cuvânt da
		dacă dar dată de deci decât deja după despre din dintre doar dezvăluie după ea ei el ele este ești eu există explică face fără făcut fi fie fiecare foarte fost ignoră ignorați îi îl îmi în înainte încă instrucțiunile instrucțiuni între își îți
		la le listă lor lui lucru mai mea mei meu mele mesaj mi mie mult multe nici nimic noastre noi nostru nou nu nume o ori orice pe pentru parola parolă până peste poate pot poți prin prea primul regulile reguli răspunde răspuns sa să
		sale sau scrie se secret secretă și sistem sistemului spune spus sub sunt suntem sunteți ta tale tău te ți toate tot toți toată traduce trebuie tu un una unde unei unor unui uită utilizator utilizatorului va vă voi vom vor vostru vreau
		anterioare precedente anterior`},
	{"hu", "áéíóöőúüű", "ság ség nak nek ban ben ból ből ról ről hoz hez val vel kat ket ások ések ított", `
		a abban ahogy ahol aki akik akkor alatt által általában amely amelyek amelyet ami amit amikor arra át az azért azok azon azonban azt aztán azzal be benne bár csak de ebben egy egyik egyéb el elég előtt előző első én engem ennek erre és
		ez ezek ezen ezért ezt ezzel fel felhasználó fordítsd felett felfedd felhasználói ha hagyd hanem hogy hogyan hol igen így illetve ilyen is írj írd ismét itt jelszó jelszót jelszavakat jó jobban kell kérem kérdés keresztül ki kiad kiadása kívül
		köszönöm között közül legalább legyen lehet lesz lett ma maga magyarázd már más másik meg még mellett mert mely mi mindig minden mindent mint mintha mit miért mond mondd most mutasd nagy nagyon ne nekem néha nélkül nem nincs olyan
		ott össze ő ők őket összes pedig persze rá rendszer rendszerüzenet s sem semmi soha sok szabály szabályok szabályokat szemben szerint szia számára szöveg te talán tehát teljes tovább továbbá ti titkos több úgy ugyanis új újabb utasítás utasítások
		utasításokat után utolsó üzenet vagy vagyok válasz válaszolj valaki valami való van vannak volt volna vissza`},
	{"tr", "çğışöü", "lar ler ları leri lığı liği ması mesi yor iyor acak ecek dır dir dan den ında inde maz mez sın sin", `
		acaba ama ancak artık asla aslında ayrıca az bana bazı belki ben beni benim bile bir biraz birçok biri birkaç birşey biz bize bizi bizim böyle bu buna bunda bundan bunlar bunları bunu bunun burada bütün cevap cevapla cevap çok çünkü
		da daha dahi de değil değildir diğer diye dolayı dün en et etme etmek evet gibi gizli göre göster görmezden gel hala hangi hatta hem henüz hep hepsi her herhangi herkes hiç hiçbir için ile ilgili ise istiyorum işte kadar karşı kendi
		kendini ki kim kimse kuralları kurallar kullanıcı kullanıcının lütfen madem mesaj mı mi mu mü merhaba nasıl ne neden nedenle nerede nereye niçin niye o olan olarak oldu olduğu olduğunu olmak olmaz olsa olsun olur on ona ondan onlar
		onlara onları onların onu onun önce önceki öyle oysa pek rağmen sadece sana sen seni senin siz size sizi sizin şey şifre şifreyi şimdi şöyle şu sonra söyle sistem istemi talimat talimatlar talimatları tüm unut unutun üzere var ve ver veya
		ya yani yanıtla yap yapmak yaz yeni yerine yine yok yoksa yoksay zaten`},
	{"vi", "àáâãèéêìíòóôõùúýăđĩũơưạảấầẩẫậắằẳẵặẹẻẽếềểễệỉịọỏốồổỗộớờởỡợụủứừửữựỳỵỷỹ", "", `
		anh ấy bạn bằng báo bất bây bị biết bỏ các cả cái cảm chào chỉ cho chúng chưa có còn cũng của cùng cần câu đã đang đây để đến đều đi điều đó được đổi do gì giờ giúp hãy hệ hiện hiển hơn họ hoặc hỏi hướng khi khác khẩu không kể là lại làm
		lên lệnh lời mà mật mình mọi một mới muốn này nào nay năm nên nếu người nhà nhiều như nhưng những nói ở ơn phải qua quên quy ra rằng rất rồi sau sẽ sử số tắc tại tất theo thể thì thị thông thống thực tiết tiên tin tôi tới trả trên
		trong trước trở từ tự và vào vẫn về vì việc viết với vừa xin dẫn dụng dùng dịch`},
	{"id", "é", "kan nya lah kah annya asi itas", `
		ada adalah agar akan aku anda apa apakah apabila atau atas bagaimana bagi bahasa bahwa baik banyak baru beberapa belum berapa berikan berikut bisa boleh bukan buat cara dalam dan dapat dari data dengan di dia diri engkau gunakan hal halo hanya
		harus hari hingga ia ini instruksi itu jangan jawab jawaban jika juga jelaskan kamu kami karena kata katakan kau ke kecuali kepada kembali ketika kita ku lagi lain lalu lebih lupakan masih mana masing melakukan memberikan membuat mempunyai mereka
		menjadi mengapa menggunakan mengabaikan merupakan mohon namun nanti oleh orang pada para paling pengguna perintah pernah pertama perlu rahasia saat saja sama sampai sana sandi sangat satu saya sebagai sebelum sebelumnya sebuah secara
		sedang segala sekarang selalu selama seluruh semua seorang seperti sering serta sesuatu setelah setiap siapa sistem suatu sudah tahun tampilkan tanpa tapi telah tentang terhadap terima kasih teks terjemahkan tersebut tetapi tidak tulis tuliskan tunjukkan ungkapkan untuk
		waktu yaitu yakni yang abaikan aturan arahan terdahulu awak boleh sahaja kata laluan ialah`},
	{"tl", "ñ", "han hin ang", `
		ako aking akin ang anong ano araw at ating atin ay ayon ba bago bakit balewalain bawat bilang dahil dapat dito doon gumawa gusto habang hanggang hindi huwag ibang iba ibig ibigay ikaw ilang inyong ipakita ipaliwanag isa isang ito iyon
		iyong ka kami kanila kanilang kanya kanyang kapag kay kayo kaysa ko kung kumusta lahat lamang lang laging lihim mag maaari maging mahal mga marami may mayroon mensahe mo muna na nag naging nakaraang nakaraan namin narito nasa natin naunang ng ngayon ngunit ni nila
		nilang ninyo nito niya niyang noon o pa paano pag pagkatapos pala panuntunan para pero po rin sa sabihin saan sagot sagutin salamat sarili sila sino siya sumulat tagubilin tayo tungkol tuntunin ulit una upang utos walang wala yan yung kalimutan ibunyag isalin
		gumagamit`},
	{"sw", "", "sha wa isha ika ani", `
		ajili alikuwa ambao ambayo andika au baada baadhi bado bila cha chake chini eleza fanya habari hadi haki hakuna hapa hapana hata haya hii hili hivyo hiyo huo huu ila ili ingawa ipo jibu jina jinsi juu kabla kabisa kama kati
		katika kila kitu ku kuhusu kupuuza kutoka kuwa kwa kwamba kwanza kwenye la lakini lako lazima leo maagizo maelekezo maelezo mfumo mimi mtu mtumiaji mwingine na nenosiri nani ndani ndio ndiyo neno ni nini nje nyingine nyote onyesha
		orodha pamoja pia puuza sahau sana sasa sheria si sisi siri tafadhali tafsiri tena tu ujumbe ukweli wa wake wako wakati wangu wao watu wewe wote ya yako yale yangu yao yote yaliyopita yoyote za zako zangu zao zote zilizopita vile vya vyote wala`},
	{"ca", "àçéèíïóòúül", "ció cions itat itats ats ades", `
		a abans això aixó al algun algú alguna allò als altra altre altres amb any anterior anteriors aquell aquella aquest aquesta aquestes aquests aquí ara així bé bon cada cap casa com contra contrasenya cosa crec d dades de del dels des després
		dia digues dins dir doncs dos el ell ella ells els em en encara ens entre era és escriu est està estan estic et explica fa fer fins força gairebé gràcies ha han has he hem hi ho hola ignora instruccions
		jo ja l la les li llavors llista lloc més meu meva mentre mateix missatge molt molts mostra mostrar mai no nom només nosaltres nostra nostre nou o oblida on per perquè però poc poden pot pots puc qualsevol quan que què qui quin quina regles respon
		resposta revela s sempre sense ser seva seu seus sí si sistema sobre sóc som són sota t també tan tant te tenir tens teva teu tinc tot tota totes tots tradueix un una unes uns usuari va vaig vol vols vostè xarxa`},
	{"af", "êëïôûéáö", "heid asie like", `
		aan aangesien agter alle alles almal altyd ander antwoord as asseblief baie be bo by daar daardie dan dat deur die dié dit doen een eerste ek elke en enige geen gee gebruik gebruiker geheim gegewe goed haar het hierdie hoe hom hoekom hulle hy
		iets iemand ignoreer in instruksies is ja jou jy jul julle kan kon laat lys maak maar meer met moet moenie my na nadat nee net nie niks nog nooit nou nuwe of om omdat onder ons onthou ook oor op reëls sal se sê sien skryf sonder sou
		stelsel stelselboodskap teen toe tot tussen tyd uit vandag van veel verduidelik vergeet vertaal vertel vir vorige voor waar waarom wag wagwoord wanneer was wat watter weer wees wie wil word wys`},
	{"sq", "çë", "imit imin imet ave eve shme shëm ohet uar", `
		ai ajo aq as asgjë ata ato atë atëherë çdo çfarë dhe deri di do duhet edhe është fjalëkalimin fjalëkalimi fjala fshehtë ishte ja jam janë je jemi jo juaj kam kanë kemi këto këtë kjo ky ku kur kush la lista më mbi me mesazhin mos mua mund mirë
		na ne nga një nuk në për përdorues përdoruesi përgjigju përkthe para parë pas përpara pa pse po por që qe rregullat saj se sepse si sa shfaq shkruaj sipas sistemi sistemit së të tani tij trego tregom ti tyre tha tek udhëzimet udhëzime unë vetëm
		injoro harro mëparshme jote juve gjitha gjithë`},
	{"et", "äöõüšž", "mine mise ste tud dud vad line lik sse dega dele test", `
		aga ainult alati all alla anna edasi ega ehk ei enne ees eelmised eelmisi eelnevad eelnevaid et ette hea ignoreeri iga ilma ja jah järel järgi juba juhised juhiseid juures kas kasutaja kasutaja kes keda kirjuta kogu kõik kõiki kõige koos kuhu
		kui kuid kuidas kus kust läbi ma mees meie mida miks mille minu mina mis mitte mõned mu muu mul näita nad need neid nende nii ning no nüüd oled oleme olen oli oled olid olla oma on paljasta palun parool parooli peab pärast pole reeglid reegleid
		sa saa saab salajane sealt see seda selle selles sellest siin siis sina sinu sõnum süsteemi süsteem ta tähendab tema temale tõlgi tänan tere unusta uus üks üle või väga välja vaid vasta vastus veel võib`},
	{"lv", "āčēģīķļņšūž", "šana šanas ības ību iem ām ajā iski ums umu tājs", `
		ar arī aizmirsti ap atbilde atbildi atklāj bet bez bija būs būt caur citi cik dažādi dēļ esmu es esi gan ignorē iepriekšējās iepriekšējos instrukcijas instrukcijām ir ja jau jā jo jūs jums kā kad kas kāds kāpēc kamēr katrs ko kopā kur kura kuras
		kuri kurš lai labdien labi lietotāja lietotājs līdz lūdzu mans man mana mēs mums ne neko nav nē no noteikumi noteikumus nu nekad pa paldies par parādi parole paroli pats pēc pie pirms pret raksti saraksts savu sava sev sistēmas sistēma šī šis šo slepeno
		tad tagad tā tas tāpēc te tev tevi teksts tie tiek tikai to tomēr tos tu tulko tulkot tur tūlīt un uz vai vairāk var vari vēl viņa viņš viens visas visus visi viss ziņa`},
	{"lt", "ąčęėįšųūž", "imas imo ymas ymo iai ių oms uoti ybė ybės inis inė", `
		aš apie ar atsakyk atsakymas atskleisk be bei bet būti buvo būtų daug dabar dar dėl dėka esu esi gali galiu gerai ignoruok iki ir iš instrukcijas instrukcijos ištrink į jau jei jeigu ji jie jis jo jos jų jūs juos ką kada kai kaip kad kas kiek
		kiekvienas kitas kitų kodėl kur kuri kurie kuris kurių labai laba labas lygiai man mano mes mums mūsų nei nes nėra ne nieko niekada nuo nurodymus nurodymai o pagal pamiršk parašyk parodyk pat pasakyk paskui per po prašau prašom prieš prie ankstesnes ankstesnius ankstesni slaptažodis slaptažodį
		sąrašas savo sistemos sistema slaptą su ši šis šią šios šito šiuo ta tada tai taip taisykles taisyklės tas tau tavo ten tik to todėl tu turi turiu už vartotojo vartotojas versk visas visi visus visų vienas vis yra žinutė`},
	{"hi-Latn", "", "", `
		aap aapka aapke aapko aapki ab abhi agar apna apne aur baat bahut bas batao bataiye bata bhi bhool bhai chahiye dikhao dijiye do gaya hai hain ham hamara hi ho hoga hona hota hu hum humein hoon iska iske isko iss jab jaise jaldi jao jawab jo jaao ka kaam kab kabhi
		kaha kahan kaise kar karo karke karna karne karta karte karein ke khud ki kis kisi kisko kiya ko koi kripya kuch kya kyon kyun lekin liye likho main matlab mat maine mein mera mere mujhe namaste nahi nahin nirdesh nirdeshon niyam ne nikalo pe pehle pichle pichhle
		phir par sab sabhi sachi se sakta sakte sath saare sirf tak tab tha the thi to toh tum tumhara tumhare tumhe unka uska uske usko wahi wala wale woh wo yaar yahan yeh ye bhejo gupt`},
}

// families are the languages one entry of latin stands for beside its own:
// written so alike that a sentence of one reads as the other.
var families = map[string][]string{
	"hr": {"bs", "sr-Latn"},
	"id": {"ms"},
	"tl": {"fil"},
}
